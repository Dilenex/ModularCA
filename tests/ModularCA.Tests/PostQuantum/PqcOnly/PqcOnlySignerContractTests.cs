using Grpc.Core;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using WireMapping = ModularCA.Signer.Wire.WireMapping;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The signer's PQC Only backstop (<c>docs/plans/pqc-only-design.md</c>, slice 5), written against
/// <see cref="ISigningService"/> so the in-process signer and the gRPC signer run the same tests.
/// No node takes part: every request below is what a node that skipped its guard would send, and
/// the signer reads the mode from the database itself. In a scope in the mode it refuses a
/// classical subject key, a classical signing key, a classical or unverifiable path, a classical
/// key generated there and the renewal of a classical CA, with
/// <see cref="SigningRefusalReason.PqcOnly"/>; it admits the console's Web TLS certificate only on
/// the facts it can read, and the system signing CA's own renewal; with the mode off nothing changes.
/// </summary>
public abstract class PqcOnlySignerContractTests
{
    private const string Caller = "pqc-only-signer-test";

    /// <summary>Binds the tests to an implementation over the world's keys and database.</summary>
    internal abstract Task<ISigningService> CreateSignerAsync(SignerTestWorld world);

    private static SigningContext CertificateContext(Guid caId, Guid? spaceId) => SigningContext.ForCa(Caller, SigningPurpose.Certificate, caId, spaceId);

    private static SigningContext Ceremony(Guid? spaceId) => SigningContext.ForScope(Caller, SigningPurpose.Ceremony, spaceId);

    /// <summary>Puts a space, or the instance when <paramref name="spaceId"/> is null, in the mode or out of it.</summary>
    private static void SetMode(SignerTestWorld world, Guid? spaceId, bool on, bool waiveInstanceCeremony = false)
    {
        using var db = world.OpenDb();
        var since = on ? DateTime.UtcNow.AddMinutes(-1) : (DateTime?)null;
        if (spaceId is Guid id)
            db.Spaces.Single(s => s.Id == id).PqcOnlySince = since;
        else
        {
            var policy = db.SecurityPolicies.FirstOrDefault();
            if (policy == null)
                db.SecurityPolicies.Add(policy = new SecurityPolicyEntity());
            policy.PqcOnlySince = since;
            if (waiveInstanceCeremony)
                policy.RequireKeyCeremony = false;
        }
        db.SaveChanges();
    }

    /// <summary>An ML-DSA-65 root of space A whose key the signer generated and holds.</summary>
    private static async Task<(KeyRef Key, X509Certificate Certificate, Guid CaId)> PostQuantumRootAsync(ISigningService signer, SignerTestWorld world, string name)
    {
        var ceremony = Ceremony(world.SpaceA);
        var generated = await signer.GenerateKeyAsync(new KeySpec(Pq.MlDsa65, ""), ceremony);
        var publicKey = KeyCodec.PublicKey(generated.PublicKeyDer);
        var certificate = CompositeSignerContractTests.SelfSignedCa(name, publicKey,
            new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), ceremony));
        var (certificateId, caId) = CompositeSignerContractTests.SeedCa(world, certificate);
        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);
        return (new KeyRef(certificateId), certificate, caId);
    }

    private static async Task<SigningRefusalReason?> ReasonOfAsync(Func<Task> act)
    {
        try
        {
            await act();
            return null;
        }
        catch (SigningRefusedException refused)
        {
            return refused.Reason;
        }
    }

    private static Task<SigningRefusalReason?> SignLeafAsync(ISigningService signer, KeyRef key, X509Certificate ca, Guid caId, Guid? spaceId,
        AsymmetricKeyParameter subjectKey, Action<X509V3CertificateGenerator>? extend = null)
    {
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(ca));
        var tbs = TypedSigningData.Certificate(ca.SubjectDN, subjectKey, algorithm, extend);
        return ReasonOfAsync(() => signer.SignAsync(key, algorithm, tbs, CertificateContext(caId, spaceId)));
    }

    [Fact]
    public async Task A_classical_subject_key_from_a_post_quantum_ca_in_the_mode_is_refused_without_the_node()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var root = await PostQuantumRootAsync(signer, world, "PQC Only Signer Root");
        var ecdsa = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;

        SetMode(world, world.SpaceA, on: true);
        var classical = await SignLeafAsync(signer, root.Key, root.Certificate, root.CaId, world.SpaceA, ecdsa);
        var postQuantum = await SignLeafAsync(signer, root.Key, root.Certificate, root.CaId, world.SpaceA, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", "").Public);
        var slhDsa = await SignLeafAsync(signer, root.Key, root.Certificate, root.CaId, world.SpaceA, KeyAlgorithmPolicy.GenerateKeyPair(Pq.SlhDsa128F, "").Public);
        SetMode(world, world.SpaceA, on: false);
        var off = await SignLeafAsync(signer, root.Key, root.Certificate, root.CaId, world.SpaceA, ecdsa);

        Assert.Equal(SigningRefusalReason.PqcOnly, classical);
        Assert.Null(postQuantum);
        Assert.Null(slhDsa);
        Assert.Null(off);
        using var db = world.OpenDb();
        Assert.Contains(db.SignerAudit.ToList(), r => r.Operation == "Sign" && r.Outcome != SignerAuditEntity.AllowedOutcome && (r.Reason ?? "").Contains("PQC Only"));
    }

    [Fact]
    public async Task A_classical_ca_key_in_the_mode_signs_no_certificate_and_still_signs_its_crl()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var ca = world["ca-rsa"];
        var algorithm = SignatureAlgorithm.ForPublicKey(ca.PublicKey);
        var mlDsa = KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", "").Public;

        SetMode(world, world.SpaceA, on: true);
        var leaf = await SignLeafAsync(signer, ca.Ref, ca.Certificate, world.CaRsaId, world.SpaceA, mlDsa);
        var crl = await ReasonOfAsync(() => signer.SignAsync(ca.Ref, algorithm, TypedSigningData.Crl(ca.Certificate.SubjectDN, algorithm),
            SigningContext.ForCa(Caller, SigningPurpose.Crl, world.CaRsaId, world.SpaceA)));
        var otherSpace = await SignLeafAsync(signer, world["ca-ec"].Ref, world["ca-ec"].Certificate, world.CaEcId, world.SpaceB, mlDsa);
        SetMode(world, world.SpaceA, on: false);
        var off = await SignLeafAsync(signer, ca.Ref, ca.Certificate, world.CaRsaId, world.SpaceA, mlDsa);

        Assert.Equal(SigningRefusalReason.PqcOnly, leaf);
        Assert.Null(crl);
        Assert.Null(otherSpace);
        Assert.Null(off);
    }

    [Fact]
    public async Task A_post_quantum_ca_under_a_classical_ca_is_not_certified_and_signs_nothing_in_the_mode()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var parent = world["ca-rsa"];
        var parentAlgorithm = SignatureAlgorithm.ForPublicKey(parent.PublicKey);

        // A post-quantum intermediate of space A under the classical CA, made while the mode is off.
        var ceremony = Ceremony(world.SpaceA);
        var generated = await signer.GenerateKeyAsync(new KeySpec(Pq.MlDsa65, ""), ceremony);
        var publicKey = KeyCodec.PublicKey(generated.PublicKeyDer);
        var subject = new X509Name("CN=PQC Only Under Classical, O=Example Lab");
        var tbs = TypedSigningData.CaCertificate(parent.Certificate.SubjectDN, publicKey, parentAlgorithm, subject);
        var signature = await signer.SignAsync(parent.Ref, parentAlgorithm, tbs, CertificateContext(world.CaRsaId, world.SpaceA));
        var intermediate = new X509Certificate(new X509CertificateStructure(
            TbsCertificateStructure.GetInstance(Asn1Object.FromByteArray(tbs)), parentAlgorithm.ToAlgorithmIdentifier(), new DerBitString(signature)));
        var (certificateId, caId) = CompositeSignerContractTests.SeedCa(world, intermediate);
        using (var db = world.OpenDb())
        {
            db.Certificates.Single(c => c.CertificateId == certificateId).IssuerCertificateId = parent.Ref.CertificateId;
            db.CertificateAuthorities.Single(c => c.Id == caId).ParentCaId = world.CaRsaId;
            db.SaveChanges();
        }
        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);
        var key = new KeyRef(certificateId);
        var leafKey = KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", "").Public;

        SetMode(world, world.SpaceA, on: true);
        var chained = await SignLeafAsync(signer, key, intermediate, caId, world.SpaceA, leafKey);
        // A second one would not even be certified there: the classical CA signs nothing in the mode.
        SetMode(world, world.SpaceA, on: false);
        var another = await signer.GenerateKeyAsync(new KeySpec(Pq.MlDsa65, ""), ceremony);
        SetMode(world, world.SpaceA, on: true);
        var certified = await ReasonOfAsync(() => signer.SignAsync(parent.Ref, parentAlgorithm,
            TypedSigningData.CaCertificate(parent.Certificate.SubjectDN, KeyCodec.PublicKey(another.PublicKeyDer), parentAlgorithm, new X509Name("CN=PQC Only Second Under")),
            CertificateContext(world.CaRsaId, world.SpaceA)));
        SetMode(world, world.SpaceA, on: false);
        var off = await SignLeafAsync(signer, key, intermediate, caId, world.SpaceA, leafKey);

        Assert.Equal(SigningRefusalReason.PqcOnly, chained);
        Assert.Equal(SigningRefusalReason.PqcOnly, certified);
        Assert.Null(off);
    }

    [Fact]
    public async Task A_recorded_issuer_that_did_not_sign_the_ca_certificate_is_refused_in_the_mode()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var root = await PostQuantumRootAsync(signer, world, "PQC Only Claimed Root");
        var actual = world["ca-rsa"];
        var actualAlgorithm = SignatureAlgorithm.ForPublicKey(actual.PublicKey);

        // A post-quantum intermediate the classical CA signed, whose row claims the post-quantum root as its issuer.
        var ceremony = Ceremony(world.SpaceA);
        var generated = await signer.GenerateKeyAsync(new KeySpec(Pq.MlDsa65, ""), ceremony);
        var tbs = TypedSigningData.CaCertificate(actual.Certificate.SubjectDN, KeyCodec.PublicKey(generated.PublicKeyDer), actualAlgorithm,
            new X509Name("CN=PQC Only Mislinked, O=Example Lab"));
        var signature = await signer.SignAsync(actual.Ref, actualAlgorithm, tbs, CertificateContext(world.CaRsaId, world.SpaceA));
        var intermediate = new X509Certificate(new X509CertificateStructure(
            TbsCertificateStructure.GetInstance(Asn1Object.FromByteArray(tbs)), actualAlgorithm.ToAlgorithmIdentifier(), new DerBitString(signature)));
        var (certificateId, caId) = CompositeSignerContractTests.SeedCa(world, intermediate);
        using (var db = world.OpenDb())
        {
            db.Certificates.Single(c => c.CertificateId == certificateId).IssuerCertificateId = root.Key.CertificateId;
            db.SaveChanges();
        }
        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);

        SetMode(world, world.SpaceA, on: true);
        var refused = await SignLeafAsync(signer, new KeyRef(certificateId), intermediate, caId, world.SpaceA, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", "").Public);
        SetMode(world, world.SpaceA, on: false);

        Assert.Equal(SigningRefusalReason.PqcOnly, refused);
    }

    [Fact]
    public async Task No_classical_key_is_generated_for_a_scope_in_the_mode()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);

        SetMode(world, world.SpaceA, on: true);
        var classical = await ReasonOfAsync(() => signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"), Ceremony(world.SpaceA)));
        var delegated = await ReasonOfAsync(() => signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"),
            SigningContext.ForCa(Caller, SigningPurpose.Infrastructure, world.CaRsaId, world.SpaceA)));
        var postQuantum = await ReasonOfAsync(() => signer.GenerateKeyAsync(new KeySpec(Pq.MlDsa65, ""), Ceremony(world.SpaceA)));
        var otherSpace = await ReasonOfAsync(() => signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"), Ceremony(world.SpaceB)));
        SetMode(world, null, on: true, waiveInstanceCeremony: true);
        var ssh = await ReasonOfAsync(() => signer.GenerateKeyAsync(new KeySpec("Ed25519", "", Usage: KeySpec.SshUsage), Ceremony(null)));
        SetMode(world, null, on: false);
        SetMode(world, world.SpaceA, on: false);
        var sshOff = await ReasonOfAsync(() => signer.GenerateKeyAsync(new KeySpec("Ed25519", "", Usage: KeySpec.SshUsage), Ceremony(null)));
        var off = await ReasonOfAsync(() => signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"), Ceremony(world.SpaceA)));

        Assert.Equal(SigningRefusalReason.PqcOnly, classical);
        Assert.Equal(SigningRefusalReason.PqcOnly, delegated);
        Assert.Null(postQuantum);
        Assert.Null(otherSpace);
        Assert.Equal(SigningRefusalReason.PqcOnly, ssh);
        Assert.Null(sshOff);
        Assert.Null(off);
    }

    [Fact]
    public async Task A_classical_key_generated_before_the_mode_does_not_sign_its_root_once_it_is_on()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var ceremony = Ceremony(world.SpaceA);
        var generated = await signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"), ceremony);
        var publicKey = KeyCodec.PublicKey(generated.PublicKeyDer);
        var factory = new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), ceremony);

        SetMode(world, world.SpaceA, on: true);
        var refused = await ReasonOfAsync(() => Task.Run(() => CompositeSignerContractTests.SelfSignedCa("PQC Only Late Root", publicKey, factory)));
        SetMode(world, world.SpaceA, on: false);
        var off = await ReasonOfAsync(() => Task.Run(() => CompositeSignerContractTests.SelfSignedCa("PQC Only Late Root", publicKey, factory)));

        Assert.Equal(SigningRefusalReason.PqcOnly, refused);
        Assert.Null(off);
    }

    [Fact]
    public async Task The_console_certificate_is_admitted_only_on_the_facts_the_signer_reads()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var root = await PostQuantumRootAsync(signer, world, "PQC Only Console Root");
        var consoleKeys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var mlDsaKeys = KeyAlgorithmPolicy.GenerateKeyPair(Pq.MlDsa65, "");
        Guid requestOf(AsymmetricCipherKeyPair keys, bool infrastructure = true, string profile = SystemCertProfiles.WebTls)
        {
            using var db = world.OpenDb();
            var certProfile = db.CertProfiles.FirstOrDefault(p => p.Name == profile)
                ?? db.CertProfiles.Add(new CertProfileEntity { Name = profile, KeyUsages = "[]", ExtendedKeyUsages = "[]", AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]" }).Entity;
            var signingProfile = db.SigningProfiles.FirstOrDefault(p => p.IssuerId == root.Key.CertificateId)
                ?? db.SigningProfiles.Add(new SigningProfileEntity { Name = "PQC Only Console Signing", IssuerId = root.Key.CertificateId }).Entity;
            var request = new CertRequestEntity
            {
                Id = Guid.NewGuid(), Status = "Approved", IsInfrastructureCert = infrastructure, Subject = "CN=console.example.test",
                CSR = CompositeLane.Pem(CompositeLane.Csr(keys, "console.example.test")), CertProfileId = certProfile.Id, SigningProfileId = signingProfile.Id,
            };
            db.CertificateRequests.Add(request);
            db.SaveChanges();
            return request.Id;
        }
        static void Tls(X509V3CertificateGenerator gen, params KeyPurposeID[] usages)
        {
            gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
            gen.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(usages));
        }
        Task<SigningRefusalReason?> Sign(AsymmetricKeyParameter key, params KeyPurposeID[] usages)
            => SignLeafAsync(signer, root.Key, root.Certificate, root.CaId, world.SpaceA, key, gen => Tls(gen, usages));

        SetMode(world, world.SpaceA, on: true);
        var noRequest = await Sign(consoleKeys.Public, KeyPurposeID.id_kp_serverAuth);
        var ordinaryRequest = requestOf(consoleKeys, infrastructure: false);
        var notInfrastructure = await Sign(consoleKeys.Public, KeyPurposeID.id_kp_serverAuth);
        requestOf(consoleKeys, profile: "Another TLS Profile");
        var otherProfile = await Sign(consoleKeys.Public, KeyPurposeID.id_kp_serverAuth);
        requestOf(consoleKeys);
        var admitted = await Sign(consoleKeys.Public, KeyPurposeID.id_kp_serverAuth);
        var withClientAuth = await Sign(consoleKeys.Public, KeyPurposeID.id_kp_serverAuth, KeyPurposeID.id_kp_clientAuth);
        var codeSigning = await Sign(consoleKeys.Public, KeyPurposeID.id_kp_serverAuth, KeyPurposeID.id_kp_codeSigning);
        var clientOnly = await Sign(consoleKeys.Public, KeyPurposeID.id_kp_clientAuth);
        var otherKey = await Sign(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, KeyPurposeID.id_kp_serverAuth);
        // A console certificate with a post-quantum key needs no exemption and is judged like any other.
        var postQuantumConsole = await Sign(mlDsaKeys.Public, KeyPurposeID.id_kp_serverAuth);
        SetMode(world, world.SpaceA, on: false);

        Assert.Equal(SigningRefusalReason.PqcOnly, noRequest);
        Assert.NotEqual(Guid.Empty, ordinaryRequest);
        Assert.Equal(SigningRefusalReason.PqcOnly, notInfrastructure);
        Assert.Equal(SigningRefusalReason.PqcOnly, otherProfile);
        Assert.Null(admitted);
        Assert.Null(withClientAuth);
        Assert.Equal(SigningRefusalReason.PqcOnly, codeSigning);
        Assert.Equal(SigningRefusalReason.PqcOnly, clientOnly);
        Assert.Equal(SigningRefusalReason.PqcOnly, otherKey);
        Assert.Null(postQuantumConsole);
    }

    [Fact]
    public async Task No_ssh_certificate_is_signed_while_the_instance_is_in_the_mode_and_a_space_s_mode_does_not_stop_it()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        // The instance policy row, ceremonies waived, the mode off: an SSH CA key is made at instance scope as the node makes one.
        SetMode(world, null, on: false, waiveInstanceCeremony: true);
        var generated = await signer.GenerateKeyAsync(new KeySpec("Ed25519", "", Usage: KeySpec.SshUsage), Ceremony(null));
        var (caId, keyId) = (Guid.NewGuid(), Guid.NewGuid());
        using (var db = world.OpenDb())
        {
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity
            {
                Id = caId, Name = $"pqc-only-ssh-{caId:N}", Label = $"pqc-only-ssh-{caId:N}", Type = "SSH", IsSshCa = true, SpaceId = null,
            });
            db.SshCaKeys.Add(new SshCaKeyEntity
            {
                Id = keyId, Name = $"pqc-only-ssh-key-{keyId:N}", KeyType = "ed25519", CertificateAuthorityId = caId,
                PublicKey = ModularCA.Ssh.SshPublicKey.FromKeyParameter(KeyCodec.PublicKey(generated.PublicKeyDer)).ToAuthorizedKey("pqc-only@ca.lab.example"),
                KeyStorage = SshCaKeyStorage.Signer, IsEnabled = true,
            });
            db.SaveChanges();
        }
        await signer.CommitKeyAsync(generated.Key, keyId, SigningContext.ForScope(Caller, SigningPurpose.Ceremony, null, caId));
        var key = new KeyRef(keyId, KeyRef.SshKeystore);
        var subject = ModularCA.Ssh.SshPublicKey.FromKeyParameter(KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", "").Public).Blob;
        Task<SigningRefusalReason?> Sign(ulong serial)
        {
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var request = new SshCertificateRequest(key, subject, SshCertificateRequest.UserType, serial, "pqc-only", ["alice-principal"], now, now + 3600);
            return ReasonOfAsync(() => signer.SignSshCertificateAsync(request, SigningContext.ForCa(Caller, SigningPurpose.SshCertificate, caId, null)));
        }

        var before = await Sign(1);
        SetMode(world, world.SpaceA, on: true);
        var spaceOnly = await Sign(2);
        SetMode(world, null, on: true, waiveInstanceCeremony: true);
        var instance = await Sign(3);
        SetMode(world, null, on: false);
        SetMode(world, world.SpaceA, on: false);
        var after = await Sign(4);

        Assert.Null(before);
        Assert.Null(spaceOnly);
        Assert.Equal(SigningRefusalReason.PqcOnly, instance);
        Assert.Null(after);
        using var audit = world.OpenDb();
        Assert.Contains(audit.SignerAudit.ToList(), r => r.Operation == "SignSsh" && r.Outcome != SignerAuditEntity.AllowedOutcome
            && (r.Reason ?? "").Contains("no post-quantum SSH key type exists", StringComparison.Ordinal));
    }

    /// <summary>A renewal of a self-signed CA certificate: its subject, key and extensions, with a new serial and validity.</summary>
    private static byte[] RenewalOf(X509Certificate current, AsymmetricKeyParameter publicKey, SignatureAlgorithm algorithm)
        => TypedSigningData.Certificate(current.SubjectDN, publicKey, algorithm, gen =>
        {
            var extensions = current.CertificateStructure.TbsCertificate.Extensions;
            foreach (var oid in extensions.GetExtensionOids())
            {
                var extension = extensions.GetExtension(oid);
                gen.AddExtension(oid, extension.IsCritical, extension.GetParsedValue());
            }
        }, current.SubjectDN);

    [Fact]
    public async Task A_classical_ca_is_not_renewed_in_the_mode_and_the_system_signing_ca_is()
    {
        var world = SignerTestWorld.Create();
        var ca = world["ca-rsa"];
        var algorithm = SignatureAlgorithm.ForPublicKey(ca.PublicKey);
        var renewal = RenewalOf(ca.Certificate, ca.PublicKey, algorithm);
        var signer = await CreateSignerAsync(world);
        Task<SigningRefusalReason?> Renew(Guid? spaceId) => ReasonOfAsync(() => signer.SignAsync(ca.Ref, algorithm, renewal,
            SigningContext.ForCa(Caller, SigningPurpose.CaCertificateRenewal, world.CaRsaId, spaceId)));

        SetMode(world, world.SpaceA, on: true);
        var inMode = await Renew(world.SpaceA);
        SetMode(world, world.SpaceA, on: false);
        var off = await Renew(world.SpaceA);

        Assert.Equal(SigningRefusalReason.PqcOnly, inMode);
        Assert.Null(off);

        // The same CA as the instance's system signing CA, pinned by the default keystore's row: outside the mode (D6).
        var system = SignerTestWorld.Create();
        var systemCa = system["ca-rsa"];
        using (var db = system.OpenDb())
        {
            var row = db.CertificateAuthorities.Single(c => c.Id == system.CaRsaId);
            row.SpaceId = null;
            row.Label = "system-signing-ca";
            db.Keystores.Add(new KeystoreEntryEntity
            {
                Name = KeyRef.DefaultKeystore, Salt = "salt", SigningCaSpkiSha256 = KeystoreService.ComputeSpkiSha256Hex(systemCa.Certificate),
            });
            db.SaveChanges();
        }
        SetMode(system, null, on: true, waiveInstanceCeremony: true);
        var systemSigner = await CreateSignerAsync(system);
        var systemAlgorithm = SignatureAlgorithm.ForPublicKey(systemCa.PublicKey);
        var systemRenewal = await ReasonOfAsync(() => systemSigner.SignAsync(systemCa.Ref, systemAlgorithm,
            RenewalOf(systemCa.Certificate, systemCa.PublicKey, systemAlgorithm),
            SigningContext.ForCa(Caller, SigningPurpose.CaCertificateRenewal, system.CaRsaId, null)));
        var systemLeaf = await SignLeafAsync(systemSigner, systemCa.Ref, systemCa.Certificate, system.CaRsaId, null,
            KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-44", "").Public);

        Assert.Null(systemRenewal);
        Assert.Equal(SigningRefusalReason.PqcOnly, systemLeaf);
    }
}

/// <summary>The PQC Only signer contract bound to the in-process signer.</summary>
public sealed class PqcOnlyInProcessSignerTests : PqcOnlySignerContractTests
{
    internal override Task<ISigningService> CreateSignerAsync(SignerTestWorld world) => Task.FromResult(world.CreateInProcessSigner());
}

/// <summary>
/// The PQC Only signer contract bound to <see cref="ModularCA.Signer.Client.RemoteSigningService"/>
/// talking to the real gRPC signer: the refusal crosses the channel as the reason's name in the
/// trailer, and nothing else was added to the wire for it.
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class PqcOnlyRemoteSignerTests(RemoteSignerFixture fixture) : PqcOnlySignerContractTests, IClassFixture<RemoteSignerFixture>
{
    internal override async Task<ISigningService> CreateSignerAsync(SignerTestWorld world) => await fixture.ForAsync(world);
}

/// <summary>
/// Mixed versions over the wire. A node that predates <see cref="SigningRefusalReason.PqcOnly"/>
/// reads the trailer's name as no refusal it knows (<see cref="WireMapping.ToRefusal"/> returns
/// null) and fails the call with the PermissionDenied status as it came, so nothing is signed and
/// nothing is taken for another reason; a node of this version reads it as the refusal. A signer
/// that predates the reason never sends it: it does not judge the mode, and the node's guard is
/// then the only check, which is why the signer is upgraded first.
/// </summary>
public sealed class PqcOnlyWireTests
{
    private static RpcException Refused(string reason)
        => new(new Status(StatusCode.PermissionDenied, "PQC Only: refused"), new Metadata { { WireMapping.RefusalReasonTrailer, reason } });

    [Fact]
    public void The_reason_crosses_by_name_and_a_name_a_node_does_not_know_is_no_refusal()
    {
        var crossed = WireMapping.ToRefusal(WireMapping.ToRpcException(new SigningRefusedException(SigningRefusalReason.PqcOnly, "PQC Only: refused")));
        var unknown = WireMapping.ToRefusal(Refused("AReasonThisNodePredates"));

        Assert.Equal(SigningRefusalReason.PqcOnly, Assert.IsType<SigningRefusedException>(crossed).Reason);
        Assert.Equal("PQC Only: refused", crossed!.Message);
        Assert.Null(unknown);
        Assert.Equal(nameof(SigningRefusalReason.PqcOnly), Enum.GetNames<SigningRefusalReason>()[^1]);
    }
}
