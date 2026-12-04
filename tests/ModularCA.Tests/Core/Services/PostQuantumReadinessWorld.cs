using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// One instance for the post-quantum readiness tests, on any provider: classical, ML-DSA and
/// composite CAs with real certificates, a system signing CA, a deleted CA and one whose
/// certificate does not parse; end-entity rows across the expiry buckets, with a revoked one, an
/// expired one, rows without a request row or an issuer, and one two request rows name; stored
/// keys awaiting the re-wrap; SSH CA keys; protocol switches; and sunset rules. Every count the
/// tests assert is written beside the row that makes it.
/// </summary>
internal sealed class PostQuantumReadinessWorld
{
    /// <summary>The time every report in the tests is taken at.</summary>
    public static readonly DateTime Now = new(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc);

    /// <summary>The earlier sunset date, of RSA-2048: the report's reference date when none is asked for.</summary>
    public static readonly DateTime RsaSunset = new(2027, 6, 1, 0, 0, 0, DateTimeKind.Utc);

    /// <summary>The later sunset date, of ECDSA.</summary>
    public static readonly DateTime EcdsaSunset = new(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    public const string Composite = "MLDSA65-ECDSA-P384-SHA512";

    public Guid SpaceOne { get; } = Guid.NewGuid();
    public Guid SpaceTwo { get; } = Guid.NewGuid();
    public Guid ClassicRoot { get; private set; }
    public Guid ClassicIssuing { get; private set; }
    public Guid PqRoot { get; private set; }
    public Guid CompositeRoot { get; private set; }
    public Guid SystemSigning { get; private set; }
    public Guid Unreadable { get; private set; }
    public Guid RetiredRoot { get; private set; }
    public Guid SshCa { get; private set; }
    public SystemConfig Config { get; } = new();
    public ApiCertificateProvider WebTls { get; } = new();

    private readonly ModularCADbContext _db;

    private PostQuantumReadinessWorld(ModularCADbContext db) => _db = db;

    /// <summary>The service over the world, with no cache.</summary>
    public PostQuantumReadinessService Service(PostQuantumReadinessCache? cache = null, ISealedSecretReadiness? sealedSecrets = null, TimeProvider? time = null)
        => new(_db, Config, WebTls, cache, sealedSecrets, time ?? new FixedTimeProvider(Now));

    public static PostQuantumReadinessWorld Seed(ModularCADbContext db)
    {
        var w = new PostQuantumReadinessWorld(db);
        var tag = Guid.NewGuid().ToString("N")[..8];
        db.Spaces.AddRange(
            new SpaceEntity { Id = w.SpaceOne, Name = $"One {tag}", Slug = $"one-{tag}" },
            new SpaceEntity { Id = w.SpaceTwo, Name = $"Two {tag}", Slug = $"two-{tag}" });
        var user = new UserEntity { Id = Guid.NewGuid(), Username = $"readiness-{tag}", Email = $"readiness-{tag}@example.test" };
        db.Users.Add(user);
        db.SaveChanges();

        // The CAs. Classic Root is ECDSA P-256 and its key is on a token; Classic Issuing is RSA 2048, signed by it.
        var classicRoot = TestCaMaterial.CreateCa("CN=Classic Root CA", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"));
        var issuingKey = KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048");
        var classicIssuing = classicRoot.Issue(BigInteger.ValueOf(0x7001), "CN=Classic Issuing CA", issuingKey.Public, isCa: true);
        var pqRoot = TestCaMaterial.CreateCa("CN=PQ Root CA", KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", string.Empty));
        var compositeRoot = TestCaMaterial.CreateCa("CN=Composite Root CA", KeyAlgorithmPolicy.GenerateKeyPair(Composite, string.Empty));
        var systemSigning = TestCaMaterial.CreateCa("CN=ModularCA System Signing CA", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384"));
        var retiredRoot = TestCaMaterial.CreateCa("CN=Retired Root CA", KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", string.Empty));

        var classicRootCert = w.CaCertificate(classicRoot.Certificate);
        var classicIssuingCert = w.CaCertificate(classicIssuing, classicRootCert.CertificateId);
        var pqRootCert = w.CaCertificate(pqRoot.Certificate);
        var compositeRootCert = w.CaCertificate(compositeRoot.Certificate);
        var systemSigningCert = w.CaCertificate(systemSigning.Certificate);
        var retiredRootCert = w.CaCertificate(retiredRoot.Certificate);
        var unreadableCert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0BAD", SubjectDN = "CN=Unreadable CA", Issuer = "CN=Unreadable CA", IsCA = true,
            RawCertificate = [1, 2, 3], NotBefore = Now.AddYears(-1), NotAfter = Now.AddYears(9),
        };
        db.Certificates.Add(unreadableCert);

        w.ClassicRoot = w.Ca("Classic Root CA", "classic-root", w.SpaceOne, classicRootCert, keyStorage: "Pkcs11");
        w.ClassicIssuing = w.Ca("Classic Issuing CA", "classic-issuing", w.SpaceOne, classicIssuingCert, parent: w.ClassicRoot);
        w.PqRoot = w.Ca("PQ Root CA", "pq-root", w.SpaceTwo, pqRootCert);
        w.CompositeRoot = w.Ca("Composite Root CA", "composite-root", w.SpaceTwo, compositeRootCert);
        w.SystemSigning = w.Ca("ModularCA System Signing CA", PostQuantumReadinessService.SystemSigningCaLabel, null, systemSigningCert);
        w.Unreadable = w.Ca("Unreadable CA", "unreadable", w.SpaceOne, unreadableCert);
        w.RetiredRoot = w.Ca("Retired Root CA", "retired-root", w.SpaceOne, retiredRootCert, deleted: true);
        var ssh = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Ops SSH", Label = "ops-ssh", IsSshCa = true, Type = "SSH" };
        db.CertificateAuthorities.Add(ssh);
        w.SshCa = ssh.Id;
        db.SaveChanges();

        // Seven live certificates under Classic Issuing (signed with RSA 2048), one revoked and one expired.
        var stored = w.Leaf(classicIssuingCert, "L1", 90, "RSA", "2048", "SHA256withRSA");          // classical, within 1 year
        w.Leaf(classicIssuingCert, "L2", 90, "RSA", "2048", "SHA256withRSA");                       // classical, within 1 year
        w.Leaf(classicIssuingCert, "L3", 2 * 365, "RSA", "2048", "SHA256withRSA");                  // classical, 1 to 3; outlives the RSA-2048 sunset
        w.Leaf(classicIssuingCert, "L4", 4 * 365 + 1, "ECDSA", "P-256", "SHA256withECDSA");         // classical, beyond 3; outlives the ECDSA sunset
        w.Leaf(classicIssuingCert, "L5", 2 * 365, "ML-DSA-65", string.Empty, "ML-DSA-65");          // post-quantum key under a classical CA: classical
        w.Leaf(classicIssuingCert, "L6", 2 * 365, "RSA", "2048", "SHA256withRSA", revoked: true);   // not live
        w.Leaf(classicIssuingCert, "L7", -1, "RSA", "2048", "SHA256withRSA");                       // not live
        w.Leaf(classicIssuingCert, "L8", 5 * 365 + 2, null, null, null);                            // no request row: key not recorded; classical by its CA
        var twice = w.Leaf(classicIssuingCert, "L9", 2 * 365, "ecdsa", "P-384", "SHA384withECDSA"); // classical, 1 to 3; named by two request rows
        db.CertificateRequests.Add(w.Request(twice, "ecdsa", "P-384", "SHA384withECDSA"));

        // Three under the ML-DSA root, one under the composite root, one under the deleted CA, two with no issuer on record.
        w.Leaf(pqRootCert, "P1", 2 * 365, "ML-DSA-65", string.Empty, "ML-DSA-65");                  // post-quantum
        w.Leaf(pqRootCert, "P2", 5 * 365 + 2, "RSA", "4096", "SHA256withRSA");                      // classical key under a post-quantum CA: classical
        w.Leaf(pqRootCert, "P3", 90, null, null, null);                                             // unknown
        w.Leaf(compositeRootCert, "C1", 4 * 365 + 1, Composite, string.Empty, Composite);           // post-quantum (composite under composite)
        w.Leaf(retiredRootCert, "D1", 90, "RSA", "2048", "SHA256withRSA");                          // classical; its CA is deleted and not listed
        w.Leaf(null, "N1", 90, "RSA", "2048", "SHA256withRSA");                                     // classical by its key; issuer not recorded
        w.Leaf(null, "N2", 4 * 365 + 1, "ML-DSA-44", string.Empty, "ML-DSA-44");                    // unknown: issuer not recorded

        // One stored key still under RSA-OAEP (its row names the RSA CA by serial), and one whose wrapping CA is not named.
        (stored.EncryptedAesForPrivateKey, stored.AesKeyEncryptionIv, stored.EncryptedPrivateKey) = ([1], [2], [3]);
        stored.EncryptionCertSerialNumber = classicIssuingCert.SerialNumber;
        db.CertificateRequests.Add(new CertRequestEntity
        {
            CSR = "stored", Subject = "CN=stored.request.test", Status = "Pending",
            EncryptedAesForPrivateKey = [1], AesKeyEncryptionIv = [2], EncryptedPrivateKey = [3],
        });

        db.SshCaKeys.AddRange(
            w.SshKey("ed25519", null, enabled: true),
            w.SshKey("ecdsa", 384, enabled: false),
            w.SshKey("rsa", 3072, enabled: true, storage: SshCaKeyStorage.Pkcs11));

        // SCEP is switched on and enabled on Classic Root; ACME is enabled on the ML-DSA root but switched off instance-wide.
        db.FeatureFlags.AddRange(
            new FeatureFlagEntity { Name = "SCEP.Enabled", Enabled = true },
            new FeatureFlagEntity { Name = "ACME.Enabled", Enabled = false });
        db.CaProtocolConfigs.AddRange(
            new CaProtocolConfigEntity { CaId = w.ClassicRoot, Protocol = "SCEP", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = w.PqRoot, Protocol = "ACME", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = w.PqRoot, Protocol = "MSAE", IsEnabled = false });

        db.Fido2Credentials.AddRange(
            new Fido2CredentialEntity { UserId = user.Id, CredentialId = Guid.NewGuid().ToByteArray(), PublicKey = [1] },
            new Fido2CredentialEntity { UserId = user.Id, CredentialId = Guid.NewGuid().ToByteArray(), PublicKey = [2] });
        db.SettingsSecrets.AddRange(
            new SettingSecretEntity { Key = "Email.SmtpPassword", Kind = "wrapped", Value = [1, 2] },
            new SettingSecretEntity { Key = "Metrics.BearerToken", Kind = "hash", Value = [3, 4] });
        db.EnrollmentTokens.Add(new EnrollmentTokenEntity
        {
            Token = $"token-{tag}", CreatedByUserId = user.Id, ExpiresAt = Now.AddDays(1), UsedForCmp = true, CmpSecretWrapped = "TUNBVw==",
        });
        db.SaveChanges();

        w.Config.CertPolicy.AlgorithmSunsetRules =
            ["ECDSA:2030-01-01", "RSA-2048:2027-06-01", "ML-DSA-44:2040-01-01", "not a rule"];

        // The Web TLS certificate: an ECDSA P-256 key, signed by Classic Root.
        var webTls = classicRoot.Issue(BigInteger.ValueOf(0x7002), "CN=ca.example.test", KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
        w.WebTls.SetCertificate(X509CertificateLoader.LoadCertificate(webTls.GetEncoded()));
        return w;
    }

    private CertificateEntity CaCertificate(Org.BouncyCastle.X509.X509Certificate certificate, Guid? issuer = null)
    {
        var row = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), IsCA = true, IssuerCertificateId = issuer,
            RawCertificate = certificate.GetEncoded(), Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
            NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
        };
        _db.Certificates.Add(row);
        return row;
    }

    private Guid Ca(string name, string label, Guid? space, CertificateEntity certificate, Guid? parent = null, string keyStorage = "Software", bool deleted = false)
    {
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = name, Label = label, SpaceId = space, CertificateId = certificate.CertificateId, ParentCaId = parent,
            Type = parent == null ? "Root" : "Intermediate", KeyStorageType = keyStorage, IsDeleted = deleted,
        };
        _db.CertificateAuthorities.Add(ca);
        return ca.Id;
    }

    private CertificateEntity Leaf(CertificateEntity? issuer, string name, int daysLeft, string? keyAlgorithm, string? keySize, string? signatureAlgorithm, bool revoked = false)
    {
        var leaf = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..20].ToUpperInvariant(),
            SubjectDN = $"CN={name}.example.test", Issuer = issuer?.SubjectDN ?? "CN=Not On Record", IssuerCertificateId = issuer?.CertificateId,
            NotBefore = Now.AddDays(-30), NotAfter = Now.AddDays(daysLeft), Revoked = revoked,
        };
        _db.Certificates.Add(leaf);
        if (keyAlgorithm != null)
            _db.CertificateRequests.Add(Request(leaf, keyAlgorithm, keySize!, signatureAlgorithm!));
        return leaf;
    }

    private CertRequestEntity Request(CertificateEntity leaf, string keyAlgorithm, string keySize, string signatureAlgorithm) => new()
    {
        CSR = "csr", Subject = leaf.SubjectDN, Status = "Issued", IssuedCertificateId = leaf.CertificateId,
        KeyAlgorithm = keyAlgorithm, KeySize = keySize, SignatureAlgorithm = signatureAlgorithm,
    };

    private SshCaKeyEntity SshKey(string type, int? size, bool enabled, string storage = SshCaKeyStorage.Signer) => new()
    {
        Name = $"ssh-{type}-{Guid.NewGuid():N}"[..24], KeyType = type, KeySize = size, PublicKey = "ssh-key", KeyStorage = storage,
        CertificateAuthorityId = SshCa, IsEnabled = enabled,
    };
}
