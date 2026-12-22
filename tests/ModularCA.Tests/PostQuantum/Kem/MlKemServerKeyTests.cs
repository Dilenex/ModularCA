using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

// MLKem.ImportPkcs8PrivateKey is experimental in .NET 10; only these tests use it, to open the delivered key.
#pragma warning disable SYSLIB5006

/// <summary>
/// Slice 1 of <c>docs/plans/ml-kem-design.md</c>, end to end through the real services: an ML-KEM
/// key the CA generates is requested with no PKCS#10, issued under an ML-DSA, a composite and a
/// classical CA, delivered once as PKCS#12, reissued, renewed with the same key, and skipped by a
/// renewal that would change it. Only a certificate profile that lists the set by name, with
/// keyEncipherment and no extended usage that signs, issues one.
/// </summary>
public sealed class MlKemServerKeyTests
{
    private const string Kem = "ML-KEM-768";
    private const string Password = "correct horse battery";
    private const string EmailProtection = "1.3.6.1.5.5.7.3.4";
    private const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    /// <summary>An issuing CA of one algorithm, with an encryption profile an administrator made for ML-KEM.</summary>
    internal sealed class Desk
    {
        public NameConstraintIssuanceTests.IssuanceWorld W { get; private init; } = null!;
        public CertificateAuthorityEntity Ca { get; private init; } = null!;
        public UserEntity User { get; private init; } = null!;
        public HeldKeyService HeldKeys { get; private init; } = null!;
        public CsrService Requests { get; private init; } = null!;
        public RecordingAuditService HeldKeyAudit { get; private init; } = null!;
        public Guid EncryptionProfileId { get; private set; }
        public SigningProfileEntity Signing => W.Db.SigningProfiles.Single(p => p.IssuerId == Ca.CertificateId);
        public X509Certificate CaCertificate => CertificateUtil.ParseFromPem(W.Db.Certificates.Single(c => c.CertificateId == Ca.CertificateId).Pem);

        public static async Task<Desk> CreateAsync(string caAlgorithm)
        {
            var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, []);
            return Over(lane.W, lane.Ca);
        }

        /// <summary>The desk over an existing world and CA: the catalog rows, the encryption profile, ML-KEM on the CA's signing profile.</summary>
        public static Desk Over(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca)
        {
            AddCatalog(w.Db);
            var user = new UserEntity { Id = Guid.NewGuid(), Username = $"kem-{Guid.NewGuid():N}"[..20], Email = "kem-holder@example.test" };
            w.Db.Users.Add(user);
            w.Db.SaveChanges();
            var audit = new RecordingAuditService();
            var heldKeys = new HeldKeyService(w.Db, new EphemeralDataProtectionProvider(), audit);
            var desk = new Desk { W = w, Ca = ca, User = user, HeldKeys = heldKeys, Requests = new CsrService(w.Db, heldKeys), HeldKeyAudit = audit };
            desk.AllowOn(ca);
            desk.EncryptionProfileId = desk.AddProfile("Encryption", "[\"digitalSignature\",\"keyEncipherment\"]", $"[\"{EmailProtection}\"]", [.. MlKem.Names]);
            return desk;
        }

        /// <summary>The OID catalog rows the profiles name, as bootstrap seeds them.</summary>
        public static void AddCatalog(ModularCADbContext db)
        {
            void Add(string oid, string name, string kind)
            {
                if (!db.OIDOptions.Any(o => o.OID == oid))
                    db.OIDOptions.Add(new OIDOptionEntity { OID = oid, FriendlyName = name, KeyUsage = kind });
            }
            Add("2.5.29.15.2", "keyEncipherment", "Standard");
            Add(EmailProtection, "emailProtection", "Extended");
            Add(ServerAuth, "serverAuth", "Extended");
            db.SaveChanges();
        }

        /// <summary>Adds the ML-KEM sets to the subject keys <paramref name="ca"/>'s signing profile allows, as an administrator would.</summary>
        public void AllowOn(CertificateAuthorityEntity ca)
        {
            var signing = W.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
            var allowed = JsonSerializer.Deserialize<List<string>>(signing.AllowedAlgorithms ?? "[]") ?? [];
            if (allowed.Count > 0)
                signing.AllowedAlgorithms = JsonSerializer.Serialize(allowed.Union(MlKem.Names));
            W.Db.SaveChanges();
        }

        /// <summary>A certificate profile with these usages and key algorithms.</summary>
        public Guid AddProfile(string name, string keyUsages, string extendedKeyUsages, string[] keyAlgorithms)
        {
            var profile = new CertProfileEntity
            {
                Name = $"{name} {Guid.NewGuid():N}"[..30], KeyUsages = keyUsages, ExtendedKeyUsages = extendedKeyUsages,
                AllowedKeyAlgorithms = JsonSerializer.Serialize(keyAlgorithms), AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]",
                ValidityPeriodMax = "P2Y",
            };
            W.Db.CertProfiles.Add(profile);
            W.Db.SaveChanges();
            return profile.Id;
        }

        public KeyEstablishmentRequest RequestFor(string commonName, string algorithm = Kem, Guid? profileId = null) => new()
        {
            SubjectDn = $"CN={commonName},O=Example Lab",
            SubjectAlternativeNames = [$"EMAIL:{commonName}@example.test"],
            KeyAlgorithm = algorithm,
            CertProfileId = profileId ?? EncryptionProfileId,
            SigningProfileId = Signing.Id,
        };

        public async Task<(CertRequestEntity Row, X509Certificate Certificate)> RequestAndIssueAsync(string commonName, string algorithm = Kem)
        {
            var id = await Requests.GenerateKeyEstablishmentRequestAsync(RequestFor(commonName, algorithm), User.Id);
            var row = W.Db.CertificateRequests.Single(r => r.Id == id);
            row.Status = "Approved";
            W.Db.SaveChanges();
            var issued = await W.Issuance.IssueCertificateAsync(id, null, DateTime.UtcNow.AddDays(30));
            return (W.Db.CertificateRequests.Single(r => r.Id == id), CertificateUtil.ParseFromPem(issued.Pem));
        }

        public HeldKeyRequester Requester => new(User.Id, User.Username, null, MustOwnRequest: true);
    }

    public static TheoryData<string> IssuingCas() => [Pq.MlDsa65, CompositeLane.MlDsa65EcdsaP384, CompositeProtocolLane.ClassicalCa];

    /// <summary>The certificate RFC 9935 describes: the ML-KEM OID with absent parameters, keyEncipherment alone and critical, no extended usage that signs, not a CA.</summary>
    internal static void AssertEncryptionCertificate(X509Certificate certificate, string algorithm, byte[] subjectPublicKeyInfo)
    {
        MlKemRfc9935Tests.AssertAbsentParameters(algorithm, certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm);
        Assert.Equal(subjectPublicKeyInfo, certificate.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded());
        Assert.Equal([false, false, true, false, false, false, false, false, false], certificate.GetKeyUsage());
        Assert.Contains(X509Extensions.KeyUsage.Id, certificate.GetCriticalExtensionOids());
        Assert.Equal([EmailProtection], certificate.GetExtendedKeyUsage().Select(o => o.Id));
        Assert.DoesNotContain(certificate.GetExtendedKeyUsage().Select(o => o.Id), SubjectKeyUsageRules.SigningExtendedUsages.ContainsKey);
        Assert.Equal(-1, certificate.GetBasicConstraints());
    }

    [Theory]
    [MemberData(nameof(IssuingCas))]
    public async Task A_server_generated_ml_kem_key_is_requested_issued_and_delivered_once(string caAlgorithm)
    {
        var desk = await Desk.CreateAsync(caAlgorithm);

        var requestId = await desk.Requests.GenerateKeyEstablishmentRequestAsync(desk.RequestFor("mail-01"), desk.User.Id);

        // The request: no PKCS#10, the key's SubjectPublicKeyInfo, generated here, and the key held.
        var row = desk.W.Db.CertificateRequests.Single(r => r.Id == requestId);
        Assert.Equal(string.Empty, row.CSR);
        Assert.Equal(RequestKeyProof.ServerGenerated, row.ProofOfPossession);
        Assert.Equal((Kem, "", ""), (row.KeyAlgorithm, row.KeySize, row.SignatureAlgorithm));
        Assert.Equal(Kem, row.HeldPrivateKeyAlgorithm);
        Assert.NotNull(row.HeldPrivateKey);
        var key = CertificateRequestKey.Read(row);
        Assert.Equal(CertificateRequestKeyKind.PublicKey, key.Kind);
        var subjectKey = Assert.IsType<MLKemPublicKeyParameters>(key.PublicKey());
        Assert.Equal("CN=mail-01,O=Example Lab", row.Subject);

        row.Status = "Approved";
        desk.W.Db.SaveChanges();
        var leaf = CertificateUtil.ParseFromPem((await desk.W.Issuance.IssueCertificateAsync(requestId, null, DateTime.UtcNow.AddDays(30))).Pem);

        // The certificate, under the CA's own algorithm.
        AssertEncryptionCertificate(leaf, Kem, row.SubjectPublicKeyInfo!);
        SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(desk.CaCertificate));
        Assert.Equal(SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(desk.CaCertificate)).ToAlgorithmIdentifier().Algorithm.Id, leaf.SigAlgOid);
        Assert.Equal("CN=mail-01,O=Example Lab", leaf.SubjectDN.ToString());
        Assert.Contains("mail-01@example.test", leaf.GetSubjectAlternativeNames().Select(n => n[1]?.ToString()));

        // The delivery: one PKCS#12 with the key and the chain; the held key is gone after it.
        var delivery = await desk.HeldKeys.DeliverAsync(requestId, Password, desk.Requester);
        Assert.Equal(HeldKeyDeliveryOutcome.Delivered, delivery.Outcome);
        var contents = Pkcs12Codec.Read(delivery.Pkcs12!, Password);
        var privateKey = Assert.IsType<MLKemPrivateKeyParameters>(contents.PrivateKey);
        Assert.Equal(subjectKey.GetEncoded(), privateKey.GetPublicKeyEncoded());
        Assert.Equal(new[] { leaf, desk.CaCertificate }, contents.Chain);
        var (ciphertext, secret) = MlKem.Encapsulate((MLKemPublicKeyParameters)KeyCodec.PublicKeyOf(leaf));
        Assert.Equal(secret, MlKem.Decapsulate(privateKey, ciphertext));

        // .NET opens the same file and holds the same key.
        var info = System.Security.Cryptography.Pkcs.Pkcs12Info.Decode(delivery.Pkcs12!, out _);
        Assert.True(info.VerifyMac(Password));
        foreach (var safe in info.AuthenticatedSafe)
            if (safe.ConfidentialityMode == System.Security.Cryptography.Pkcs.Pkcs12ConfidentialityMode.Password)
                safe.Decrypt(Password);
        var bag = info.AuthenticatedSafe.SelectMany(s => s.GetBags()).OfType<System.Security.Cryptography.Pkcs.Pkcs12ShroudedKeyBag>().Single();
        var pkcs8 = System.Security.Cryptography.Pkcs.Pkcs8PrivateKeyInfo.DecryptAndDecode(Password, bag.EncryptedPkcs8PrivateKey, out _);
        Assert.Equal(MlKem.OidOf(Kem), pkcs8.AlgorithmId.Value);
        if (MLKem.IsSupported)
        {
            using var dotNet = MLKem.ImportPkcs8PrivateKey(pkcs8.Encode());
            Assert.Equal(secret, dotNet.Decapsulate(ciphertext));
            Assert.Equal(subjectKey.GetEncoded(), dotNet.ExportEncapsulationKey());
        }
        var certificates = info.AuthenticatedSafe.SelectMany(s => s.GetBags()).OfType<System.Security.Cryptography.Pkcs.Pkcs12CertBag>().ToList();
        Assert.Contains(certificates, c => c.GetCertificate().RawData.AsSpan().SequenceEqual(leaf.GetEncoded()));

        Assert.Null(desk.W.Db.CertificateRequests.Single(r => r.Id == requestId).HeldPrivateKey);
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, (await desk.HeldKeys.DeliverAsync(requestId, Password, desk.Requester)).Outcome);
        Assert.Contains(desk.HeldKeyAudit.Entries, e => e.Action == ModularCA.Shared.Enums.AuditActionType.HeldKeyDelivered);
    }

    /// <summary>POST /api/v1/user/requests (<see cref="CsrService.GenerateCsrAsync"/>) takes an ML-KEM key too, and answers no CSR.</summary>
    [Fact]
    public async Task The_generate_endpoint_s_service_takes_an_ml_kem_key_and_makes_no_csr()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);

        var generated = await desk.Requests.GenerateCsrAsync(new CreateCsrRequest
        {
            SubjectName = "CN=generated-01,O=Example Lab", SubjectAlternativeNames = ["EMAIL:generated-01@example.test"],
            KeyAlgorithm = "ml-kem-768", KeySize = "", SignatureAlgorithm = "",
            CertificateProfileId = desk.EncryptionProfileId, SigningProfileId = desk.Signing.Id,
        }, desk.User.Id);

        Assert.Equal((string.Empty, true), (generated.CsrPem, generated.KeyHeld));
        var row = desk.W.Db.CertificateRequests.Single(r => r.Id == generated.RequestId);
        Assert.Equal((Kem, RequestKeyProof.ServerGenerated, string.Empty), (row.KeyAlgorithm, row.ProofOfPossession, row.CSR));
        row.Status = "Approved";
        desk.W.Db.SaveChanges();
        var leaf = CertificateUtil.ParseFromPem((await desk.W.Issuance.IssueCertificateAsync(row.Id, null, DateTime.UtcNow.AddDays(30))).Pem);
        AssertEncryptionCertificate(leaf, Kem, row.SubjectPublicKeyInfo!);
    }

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-1024")]
    public async Task Every_parameter_set_issues(string algorithm)
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var (row, leaf) = await desk.RequestAndIssueAsync("set-" + algorithm.ToLowerInvariant(), algorithm);
        AssertEncryptionCertificate(leaf, algorithm, row.SubjectPublicKeyInfo!);
    }

    // ---- What a profile must say -----------------------------------------------------------

    [Fact]
    public async Task A_profile_that_does_not_list_ml_kem_refuses_it_and_says_where_to_add_it()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var seeded = desk.AddProfile("Seeded", "[\"keyEncipherment\"]", $"[\"{EmailProtection}\"]", [.. KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms]);
        var unrestricted = desk.AddProfile("Unrestricted", "[\"keyEncipherment\"]", $"[\"{EmailProtection}\"]", []);
        var other = desk.AddProfile("Other set", "[\"keyEncipherment\"]", $"[\"{EmailProtection}\"]", ["ML-KEM-1024"]);

        foreach (var profile in new[] { seeded, unrestricted, other })
        {
            var refusal = await Assert.ThrowsAsync<ProfileValidationException>(
                () => desk.Requests.GenerateKeyEstablishmentRequestAsync(desk.RequestFor("refused", Kem, profile), desk.User.Id));
            Assert.Equal("Key algorithm", refusal.Parameter);
            Assert.Contains("lists it by name", refusal.Remediation);
        }
        Assert.DoesNotContain(desk.W.Db.CertificateRequests, r => r.Subject.StartsWith("CN=refused"));
    }

    [Theory]
    [InlineData("[\"digitalSignature\"]", EmailProtection, "Add keyEncipherment to the certificate profile's key usages.")]
    [InlineData("[]", EmailProtection, "Add keyEncipherment to the certificate profile's key usages.")]
    [InlineData("[\"keyEncipherment\"]", ServerAuth, "Remove serverAuth (1.3.6.1.5.5.7.3.1) from the certificate profile's extended key usages.")]
    public async Task A_profile_whose_usages_do_not_fit_refuses_the_request_with_the_remediation(string keyUsages, string extended, string remediation)
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var profile = desk.AddProfile("Unfit", keyUsages, $"[\"{extended}\"]", [Kem]);

        var refusal = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => desk.Requests.GenerateKeyEstablishmentRequestAsync(desk.RequestFor("unfit", Kem, profile), desk.User.Id));

        Assert.Equal(ErrorCodes.KeyUsageUnusableForKey, refusal.Code);
        Assert.StartsWith(remediation, refusal.Remediation);
        Assert.DoesNotContain(desk.W.Db.CertificateRequests, r => r.Subject.StartsWith("CN=unfit"));

        // And the form's key options say the same, with the remediation, and offer none.
        var options = await KeyOptionsAsync(desk, profile);
        Assert.DoesNotContain(options.Options, o => MlKem.IsMlKem(o.Algorithm));
        var refused = Assert.Single(options.Refused, r => r.Algorithm == Kem);
        Assert.Contains(remediation, refused.Reason);
    }

    private static Task<ModularCA.Shared.Models.Issuance.ServerKeyOptions> KeyOptionsAsync(Desk desk, Guid profileId, DefaultKeyFamily family = DefaultKeyFamily.Classical)
        => new ServerKeyOptionsService(desk.W.Db, new ProfileResolutionService(desk.W.Db, NullLogger<ProfileResolutionService>.Instance),
            new IssuanceValidationService(desk.W.Db, NullLogger<IssuanceValidationService>.Instance),
            new SystemConfig { CertPolicy = new CertPolicyConfig { DefaultKeyFamily = family } })
            .ResolveAsync(desk.Signing.Id, profileId)!
            .ContinueWith(t => t.Result!);

    [Fact]
    public async Task The_key_options_offer_ml_kem_only_where_the_profile_lists_it_and_never_pre_select_it()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);

        var encryption = await KeyOptionsAsync(desk, desk.EncryptionProfileId);
        Assert.Equal(MlKem.Names, encryption.Options.Where(o => MlKem.IsMlKem(o.Algorithm)).Select(o => o.Algorithm));
        Assert.All(encryption.Options.Where(o => MlKem.IsMlKem(o.Algorithm)), o => Assert.Equal((null, ""), (o.KeySize, o.SignatureAlgorithm)));
        // The profile lists only ML-KEM, so nothing is pre-selected, under either default.
        Assert.Null(encryption.Preferred);
        Assert.Null((await KeyOptionsAsync(desk, desk.EncryptionProfileId, DefaultKeyFamily.PostQuantum)).Preferred);

        // A profile that lists ML-KEM beside other keys pre-selects one of the others.
        var mixed = desk.AddProfile("Mixed", "[\"digitalSignature\",\"keyEncipherment\"]", $"[\"{EmailProtection}\"]", ["RSA", "ML-DSA-65", Kem]);
        var mixedOptions = await KeyOptionsAsync(desk, mixed, DefaultKeyFamily.PostQuantum);
        Assert.Contains(mixedOptions.Options, o => o.Algorithm == Kem);
        Assert.Equal("ML-DSA-65", mixedOptions.Preferred!.Algorithm);
        Assert.Equal("RSA", (await KeyOptionsAsync(desk, mixed)).Preferred!.Algorithm);

        // The leaf profile of the world lists no ML-KEM set: none is offered or refused.
        var leaf = await KeyOptionsAsync(desk, desk.W.LeafProfileId);
        Assert.DoesNotContain(leaf.Options, o => MlKem.IsMlKem(o.Algorithm));
        Assert.DoesNotContain(leaf.Refused, o => MlKem.IsMlKem(o.Algorithm));
    }

    // ---- Reissue, bulk reissue and renewal ---------------------------------------------------

    [Fact]
    public async Task A_single_reissue_certifies_the_same_ml_kem_key_and_the_link_row_carries_it()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var (row, leaf) = await desk.RequestAndIssueAsync("reissue-01");
        var certificateId = row.IssuedCertificateId!.Value;

        var reissued = CertificateUtil.ParseFromPem((await desk.W.Issuance.ReissueCertificateAsync(certificateId, null, null, null, null)).Pem);

        AssertEncryptionCertificate(reissued, Kem, row.SubjectPublicKeyInfo!);
        Assert.NotEqual(leaf.SerialNumber, reissued.SerialNumber);
        Assert.Equal(leaf.SubjectDN, reissued.SubjectDN);
        using var db = desk.W.World.OpenDb();
        Assert.True(db.Certificates.Single(c => c.CertificateId == certificateId).IsReissued);
        var link = Assert.Single(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == certificateId));
        Assert.Equal((string.Empty, RequestKeyProof.ServerGenerated), (link.CSR, link.ProofOfPossession));
        Assert.Equal(row.SubjectPublicKeyInfo, link.SubjectPublicKeyInfo);
        // The held key is not carried: it was the original request's to deliver.
        Assert.Null(link.HeldPrivateKey);
    }

    /// <summary>
    /// A request without a CSR has its subject encoded from text, overrides or none: a reissue
    /// whose certificate would carry '?' in the country is refused, and the original stays in service.
    /// </summary>
    [Fact]
    public async Task A_reissue_whose_text_subject_would_lose_a_character_is_refused()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var (row, _) = await desk.RequestAndIssueAsync("reissue-lossy");
        var certificateId = row.IssuedCertificateId!.Value;
        var stored = desk.W.Db.CertificateRequests.Single(r => r.Id == row.Id);
        (stored.Subject, stored.SubjectOverrides, stored.SanOverrides) = ("CN=reissue-lossy,C=\u00C9U", null, null);
        await desk.W.Db.SaveChangesAsync();

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => desk.W.Issuance.ReissueCertificateAsync(certificateId, null, null, null, null));

        Assert.Equal(ErrorCodes.SubjectDnOverrideInvalid, refused.Code);
        using var db = desk.W.World.OpenDb();
        Assert.False(db.Certificates.Single(c => c.CertificateId == certificateId).IsReissued);
        Assert.Empty(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == certificateId));
    }

    [Fact]
    public async Task A_bulk_reissue_plans_and_runs_an_ml_kem_certificate_to_another_ca_over_the_same_key()
    {
        var lane = await BulkReissueTests.Lane.CreateAsync();
        var desk = Desk.Over(lane.W, lane.Source);
        var target = await lane.CreateHierarchyAsync("KEM target", Pq.MlDsa65);
        desk.AllowOn(target);
        var id = await desk.Requests.GenerateKeyEstablishmentRequestAsync(desk.RequestFor("bulk-01"), lane.Holder.Id);
        var request = lane.W.Db.CertificateRequests.Single(r => r.Id == id);
        request.Status = "Approved";
        lane.W.Db.SaveChanges();
        await lane.W.Issuance.IssueCertificateAsync(id, null, DateTime.UtcNow.AddDays(30));
        var leafId = lane.W.Db.CertificateRequests.Single(r => r.Id == id).IssuedCertificateId!.Value;

        var plan = await lane.PlanAsync(lane.Source, new ModularCA.Shared.Models.BulkReissue.BulkReissuePlanRequest { TargetCaId = target.Id });
        Assert.Equal(BulkReissuePlanOutcomes.WouldReissue, lane.Rows(plan.Id)[leafId].Plan);

        var run = await lane.RunAsync(plan.Id);

        var item = lane.Rows(plan.Id)[leafId];
        Assert.Equal(BulkReissueRunOutcomes.Reissued, item.Outcome);
        var replacement = lane.Row(item.NewCertificateId!.Value);
        Assert.Equal(target.CertificateId, replacement.IssuerCertificateId);
        var parsed = CertificateUtil.ParseFromPem(replacement.Pem);
        AssertEncryptionCertificate(parsed, Kem, request.SubjectPublicKeyInfo!);
        SignatureVerification.VerifyCertificate(parsed, KeyCodec.PublicKeyOf(lane.CertificateOf(target.CertificateId!.Value)));
        Assert.Equal(BulkReissueStates.Completed, run.State);
    }

    /// <summary>The job, over the world, with auto-renewal on and auto-approval, renewing certificates that end within 60 days.</summary>
    private static AutoRenewalJob Renewal(Desk desk, bool rotate, RecordingAuditService audit)
    {
        var config = new SystemConfig();
        config.AutoRenewal.Enabled = true;
        config.AutoRenewal.AutoApprove = true;
        config.AutoRenewal.RenewDaysBeforeExpiry = 60;
        config.AutoRenewal.RequireKeyRotation = rotate;
        var services = new ServiceCollection().BuildServiceProvider();
        return new AutoRenewalJob(desk.W.Db, desk.W.Issuance, desk.Requests, audit, new RecordingAlertService(), new NoopNotificationService(),
            config, NullLogger<AutoRenewalJob>.Instance, services,
            new SchedulerJobRunner(services, NullLogger<SchedulerJobRunner>.Instance, config, "kem-tests"));
    }

    [Fact]
    public async Task A_renewal_with_the_same_key_certifies_the_ml_kem_key_again()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var (row, _) = await desk.RequestAndIssueAsync("renew-01");
        var audit = new RecordingAuditService();

        await Renewal(desk, rotate: false, audit).RunAsync(CancellationToken.None);

        using var db = desk.W.World.OpenDb();
        var renewal = Assert.Single(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == row.IssuedCertificateId));
        Assert.Equal((string.Empty, RequestKeyProof.ServerGenerated, "Issued"), (renewal.CSR, renewal.ProofOfPossession, renewal.Status));
        Assert.Equal(row.SubjectPublicKeyInfo, renewal.SubjectPublicKeyInfo);
        var renewed = CertificateUtil.ParseFromPem(db.Certificates.Single(c => c.CertificateId == renewal.IssuedCertificateId).Pem);
        AssertEncryptionCertificate(renewed, Kem, row.SubjectPublicKeyInfo!);
        Assert.Contains(audit.Entries, e => e.Action == "AutoRenewal.RenewedSameKey");
    }

    [Fact]
    public async Task A_renewal_with_a_new_key_skips_an_ml_kem_certificate_and_audits_why()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var (row, _) = await desk.RequestAndIssueAsync("rotate-01");
        var audit = new RecordingAuditService();
        var requestsBefore = desk.W.Db.CertificateRequests.Count();

        await Renewal(desk, rotate: true, audit).RunAsync(CancellationToken.None);

        using var db = desk.W.World.OpenDb();
        Assert.Empty(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == row.IssuedCertificateId));
        Assert.Equal(requestsBefore, db.CertificateRequests.Count());
        var skipped = Assert.Single(audit.Entries, e => e.Action == AutoRenewalJob.KemRotationSkippedAction);
        Assert.Equal(db.Certificates.Single(c => c.CertificateId == row.IssuedCertificateId).SerialNumber, skipped.TargetId);
        Assert.Contains(AutoRenewalJob.KemRotationSkippedReason, JsonSerializer.Serialize(skipped.Details));
        Assert.DoesNotContain(audit.Entries, e => e.Action is "AutoRenewal.Failed" or "AutoRenewal.RenewedRekeyed");
    }

    // ---- The one reader of a request's key ---------------------------------------------------

    [Fact]
    public void The_reader_tells_the_three_shapes_of_a_request_row_apart_and_parses_nothing_until_asked()
    {
        var kem = MlKem.GenerateKeyPair(Kem);
        var spki = KeyCodec.SubjectPublicKeyInfoOf(kem.Public).GetDerEncoded();
        var ecdsa = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var ecdsaSpki = KeyCodec.SubjectPublicKeyInfoOf(ecdsa.Public).GetDerEncoded();
        var pem = CompositeLane.Pem(CompositeLane.Csr(ecdsa, "reader.example.test"));

        var pkcs10 = CertificateRequestKey.Read(new CertRequestEntity { CSR = pem });
        var cmp = CertificateRequestKey.Read(new CertRequestEntity { CSR = $"-----CMP-PUBKEY-----\n{Convert.ToBase64String(ecdsaSpki)}\n-----END CMP-PUBKEY-----" });
        var publicKey = CertificateRequestKey.Read(new CertRequestEntity { CSR = "", SubjectPublicKeyInfo = spki, ProofOfPossession = RequestKeyProof.ServerGenerated, KeyAlgorithm = Kem });
        var none = CertificateRequestKey.Read(new CertRequestEntity { CSR = "  " });
        var broken = CertificateRequestKey.Read(new CertRequestEntity { CSR = "-----CMP-PUBKEY-----\nAAAA\n" });

        Assert.Equal(CertificateRequestKeyKind.Pkcs10, pkcs10.Kind);
        Assert.Equal(CertificateRequestKeyKind.LegacyCmp, cmp.Kind);
        Assert.Equal(CertificateRequestKeyKind.PublicKey, publicKey.Kind);
        Assert.Equal(CertificateRequestKeyKind.None, none.Kind);
        Assert.Equal(CertificateRequestKeyKind.LegacyCmp, broken.Kind);

        Assert.Equal(ecdsaSpki, pkcs10.SubjectPublicKeyInfoDer());
        Assert.Equal(ecdsaSpki, cmp.SubjectPublicKeyInfoDer());
        Assert.Equal(spki, publicKey.SubjectPublicKeyInfoDer());
        Assert.Equal(RequestKeyProof.ServerGenerated, publicKey.Proof);
        Assert.Null(cmp.Proof);
        Assert.True(publicKey.IsKeyEstablishmentOnly && publicKey.IsPublicKeyOnly && cmp.IsPublicKeyOnly && !pkcs10.IsPublicKeyOnly);
        Assert.IsType<MLKemPublicKeyParameters>(publicKey.PublicKey());
        Assert.False(none.HasKey);
        Assert.Throws<FormatException>(() => cmp.Pkcs10());
        Assert.Throws<FormatException>(() => publicKey.Pkcs10());
        Assert.Throws<FormatException>(() => none.SubjectPublicKeyInfoDer());
        Assert.ThrowsAny<Exception>(() => broken.PublicKey());

        // What a projection that does not load the row reads, by the same rule.
        Assert.Equal(CertificateRequestKeyKind.LegacyCmp, CertificateRequestKey.KindOf(true, true, false));
        Assert.Equal(CertificateRequestKeyKind.Pkcs10, CertificateRequestKey.KindOf(true, false, true));
        Assert.Equal(CertificateRequestKeyKind.PublicKey, CertificateRequestKey.KindOf(false, false, true));
        Assert.Equal(CertificateRequestKeyKind.None, CertificateRequestKey.KindOf(false, false, false));
    }

    [Fact]
    public void Carrying_a_request_s_key_copies_the_csr_or_the_public_key_and_its_proof()
    {
        var spki = KeyCodec.SubjectPublicKeyInfoOf(MlKem.GenerateKeyPair(Kem).Public).GetDerEncoded();
        var original = new CertRequestEntity { CSR = "", SubjectPublicKeyInfo = spki, ProofOfPossession = RequestKeyProof.ServerGenerated };
        var next = new CertRequestEntity { CSR = "stale" };

        CertificateRequestKey.CarryTo(original, next);

        Assert.Equal((string.Empty, RequestKeyProof.ServerGenerated), (next.CSR, next.ProofOfPossession));
        Assert.Equal(spki, next.SubjectPublicKeyInfo);
        Assert.NotSame(spki, next.SubjectPublicKeyInfo);
        CertificateRequestKey.CarryTo(new CertRequestEntity { CSR = "-----BEGIN CERTIFICATE REQUEST-----" }, next);
        Assert.Equal(("-----BEGIN CERTIFICATE REQUEST-----", null, null), (next.CSR, next.SubjectPublicKeyInfo, next.ProofOfPossession));
        CertificateRequestKey.CarryTo(null, next);
        Assert.Equal(string.Empty, next.CSR);
    }

    /// <summary>
    /// A row that holds a public key and no PKCS#10 is issued only when its account of the key holds
    /// up: possession proved by the CA's own generation or the holder's challenge (nothing else), an
    /// ML-KEM key, of the algorithm the row says.
    /// </summary>
    [Theory]
    [InlineData(null, Kem, true, "no proof of possession this version accepts")]
    [InlineData(RequestKeyProof.CmpEncryptedCert, Kem, true, "no proof of possession this version accepts")]
    [InlineData("Anything", Kem, true, "no proof of possession this version accepts")]
    [InlineData(RequestKeyProof.KemChallenge, "ML-KEM-512", true, "records ML-KEM-512 and holds an ML-KEM-768 key")]
    [InlineData(RequestKeyProof.KemChallenge, "ECDSA", false, "for an ML-KEM key only")]
    [InlineData(RequestKeyProof.ServerGenerated, "ML-KEM-512", true, "records ML-KEM-512 and holds an ML-KEM-768 key")]
    [InlineData(RequestKeyProof.ServerGenerated, "ECDSA", false, "for an ML-KEM key only")]
    public void A_public_key_row_whose_account_does_not_hold_up_is_refused(string? proof, string recorded, bool kemKey, string message)
    {
        var key = kemKey ? MlKem.GenerateKeyPair(Kem).Public : KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var row = new CertRequestEntity { CSR = "", SubjectPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(key).GetDerEncoded(), ProofOfPossession = proof, KeyAlgorithm = recorded };

        var refusal = Assert.Throws<InvalidRequestException>(() => CertificateIssuanceService.KeyEstablishmentKeyOf(CertificateRequestKey.Read(row), row));
        Assert.Contains(message, refusal.Message);
    }

    // ---- A CMP request row of before ---------------------------------------------------------

    /// <summary>
    /// A request CMP stored with its key behind the marker still issues as it did, read through
    /// the one reader, with the subject CMP recorded; and a reissue of what it issued is refused
    /// as it always was, since the row holds no PKCS#10.
    /// </summary>
    [Fact]
    public async Task A_cmp_marker_row_still_issues_and_its_reissue_is_refused_as_before()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var spki = KeyCodec.SubjectPublicKeyInfoOf(keys.Public).GetDerEncoded();
        var row = new CertRequestEntity
        {
            CSR = $"-----CMP-PUBKEY-----\n{Convert.ToBase64String(spki)}\n-----END CMP-PUBKEY-----",
            Subject = "CN=cmp-device-01,O=Example Lab", SubjectAlternativeNames = "[\"DNS:cmp-device-01.example.test\"]",
            Status = "Approved", KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            CertProfileId = desk.W.LeafProfileId, SigningProfileId = desk.Signing.Id,
        };
        desk.W.Db.CertificateRequests.Add(row);
        desk.W.Db.SaveChanges();

        var issued = CertificateUtil.ParseFromPem((await desk.W.Issuance.IssueCertificateAsync(row.Id, null, DateTime.UtcNow.AddDays(30))).Pem);

        Assert.Equal(spki, issued.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded());
        Assert.Equal("CN=cmp-device-01,O=Example Lab", issued.SubjectDN.ToString());
        var certificateId = desk.W.Db.CertificateRequests.Single(r => r.Id == row.Id).IssuedCertificateId!.Value;
        var refusal = await Assert.ThrowsAsync<FormatException>(() => desk.W.Issuance.ReissueCertificateAsync(certificateId, null, null, null, null));
        Assert.Equal("Failed to parse CSR from PEM input", refusal.Message);
    }

    // ---- The readiness report ----------------------------------------------------------------

    [Fact]
    public async Task The_readiness_report_counts_an_ml_kem_certificate_as_post_quantum()
    {
        var desk = await Desk.CreateAsync(Pq.MlDsa65);
        var (_, leaf) = await desk.RequestAndIssueAsync("ready-01");

        Assert.Equal(AlgorithmFamily.PostQuantum, AlgorithmFamily.OfKey(KeyCodec.PublicKeyOf(leaf)));
        Assert.Equal(AlgorithmFamily.PostQuantum, AlgorithmFamily.OfSignatureOn(leaf));
        Assert.Equal(Kem, PostQuantumReadinessService.KeyAlgorithmName("ml-kem-768"));

        var report = await new PostQuantumReadinessService(desk.W.Db, new SystemConfig()).ReadAsync(PostQuantumReadinessScope.WholeInstance);

        var row = Assert.Single(report.Certificates.BySubjectKey, r => r.Algorithm == Kem);
        Assert.Equal((AlgorithmFamily.PostQuantum, 1), (row.Family, row.Total));
        // Signed by an ML-DSA-65 CA, so the certificate is counted post-quantum as a whole.
        Assert.True(report.Certificates.PostQuantum.Total >= 1);
    }
}

#pragma warning restore SYSLIB5006
