using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Est;
using ModularCA.Core.Services.Msae;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Where a request over a Composite ML-DSA key is taken in besides the protocol happy paths
/// (roadmap Q3.7): the console's CSR reader and upload, the profiles' key rules, a CMC wrapper,
/// and a key that names a composite algorithm and does not decode. Each refusal is the entry
/// point's own: a typed request refusal the API answers 400, the protocol's error, never a fault.
/// </summary>
public sealed class CompositeRequestIntakeTests
{
    private const string Rsa2048Composite = CompositeProtocolLane.MlDsa44Rsa2048Pss;

    /// <summary>A PKCS#10 that names <paramref name="algorithm"/> over a key one byte short, signed by the whole key.</summary>
    private static Pkcs10CertificationRequest CsrOverATruncatedKey(string algorithm, string dnsName)
    {
        var keys = CompositeLane.Keys(algorithm);
        var whole = CompositeLane.Csr(keys, dnsName);
        var info = whole.GetCertificationRequestInfo();
        var truncated = new CertificationRequestInfo(info.Subject, CompositeProtocols.TruncatedKey(algorithm), info.Attributes);
        var signature = CompositeMlDsaSigner.Sign((CompositeMlDsaPrivateKey)keys.Private, truncated.GetDerEncoded(), null);
        return new Pkcs10CertificationRequest(
            new CertificationRequest(truncated, whole.SignatureAlgorithm, new DerBitString(signature)).GetDerEncoded());
    }

    private static (CsrService Requests, UserEntity Requester) Requests(CompositeProtocolLane lane)
    {
        var user = new UserEntity { Id = Guid.NewGuid(), Username = $"requester-{Guid.NewGuid():N}", Email = "requester@example.test" };
        lane.W.Db.Users.Add(user);
        lane.W.Db.SaveChanges();
        return (new CsrService(lane.W.Db, new HeldKeyService(lane.W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService())), user);
    }

    private static Guid SigningProfileId(CompositeProtocolLane lane) => lane.W.Db.SigningProfiles.Single(p => p.IssuerId == lane.Ca.CertificateId).Id;

    private static EstService Est(CompositeProtocolLane lane)
    {
        var profiles = new ProfileResolutionService(lane.W.Db, NullLogger<ProfileResolutionService>.Instance);
        return new EstService(lane.W.Db, lane.W.World.Keystore, lane.Resolver, PostQuantumWorld.NoAudit(),
            new RequestProfileValidationService(lane.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            lane.Pipeline, NullLogger<EstService>.Instance);
    }

    private static Task<byte[]> EnrollAsync(CompositeProtocolLane lane, Pkcs10CertificationRequest csr, string name)
        => Est(lane).SimpleEnrollAsync(Convert.ToBase64String(csr.GetDerEncoded()), lane.Ca.Label, "10.0.0.5", clientCert: null, isAuthenticated: true, callerUsername: name);

    // ── The console: reading a pasted CSR, and uploading one ────────────────────────────────

    /// <summary>
    /// The console's CSR reader (<c>parse-csr</c>) names a composite key and its signature by the
    /// product name and says the request is valid only when both halves of its signature verify.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    [InlineData(CompositeLane.MlDsa87EcdsaP384)]
    [InlineData(Rsa2048Composite)]
    public void The_csr_reader_names_a_composite_request_and_says_whether_both_halves_verify(string algorithm)
    {
        var csr = CompositeLane.Csr(CompositeLane.Keys(algorithm), "device-10.example.test");

        var read = CertificateUtil.ParseCsrDetailed(CompositeLane.Pem(csr));
        Assert.True(read.Valid, string.Join("; ", read.ValidationErrors));
        Assert.Equal(algorithm, read.KeyAlgorithm);
        Assert.Equal(algorithm, read.SignatureAlgorithm);
        Assert.Equal(string.Empty, read.KeySize);

        foreach (var mlDsaHalf in new[] { true, false })
            Assert.False(CertificateUtil.ParseCsrDetailed(CompositeLane.Pem(CompositeProtocols.WithHalfChanged(csr, mlDsaHalf))).Valid);

        var signed = CertificateUtil.ParseSignedCsr(CompositeLane.Pem(csr));
        Assert.Equal(algorithm, signed.KeyAlgorithm);
        Assert.Equal(algorithm, signed.SignatureAlgorithm);
        foreach (var mlDsaHalf in new[] { true, false })
        {
            var refused = Assert.Throws<InvalidRequestException>(
                () => CertificateUtil.ParseSignedCsr(CompositeLane.Pem(CompositeProtocols.WithHalfChanged(csr, mlDsaHalf))));
            Assert.Equal(ErrorCodes.CsrSignatureInvalid, refused.Code);
            Assert.Equal(400, refused.Status);
        }
    }

    /// <summary>
    /// An upload whose CSR names a composite algorithm over a key that does not decode, or whose
    /// signature has a half spoiled, is refused as a request that is not valid, which the API
    /// answers 400; nothing is stored. The whole request is stored under the composite name.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(Pq.MlDsa65, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeProtocolLane.ClassicalCa, Rsa2048Composite)]
    public async Task An_upload_is_stored_under_the_composite_name_or_refused_as_a_request_that_is_not_valid(string caAlgorithm, string algorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [algorithm]);
        var (requests, user) = Requests(lane);
        var csr = CompositeLane.Csr(CompositeLane.Keys(algorithm), "device-11.example.test");

        // The controllers settle the names against the request profile first; that step leaves a CSR it
        // cannot read to the upload, and the upload refuses it.
        var truncated = CompositeLane.Pem(CsrOverATruncatedKey(algorithm, "device-11.example.test"));
        var settlement = new RequestProfileEnforcement(lane.W.Db, new ProfileResolutionService(lane.W.Db, NullLogger<ProfileResolutionService>.Instance));
        Assert.Null(await settlement.SettleUploadAsync(Guid.NewGuid(), lane.W.LeafProfileId, SigningProfileId(lane), selfService: false, truncated, null, null));
        var unreadable = await Assert.ThrowsAsync<InvalidRequestException>(
            () => requests.UploadCsrAsync(truncated, lane.W.LeafProfileId, SigningProfileId(lane), user.Id));
        Assert.Equal(ErrorCodes.CsrUnreadable, unreadable.Code);
        Assert.Equal(400, unreadable.Status);
        foreach (var mlDsaHalf in new[] { true, false })
        {
            var spoiled = await Assert.ThrowsAsync<InvalidRequestException>(() => requests.UploadCsrAsync(
                CompositeLane.Pem(CompositeProtocols.WithHalfChanged(csr, mlDsaHalf)), lane.W.LeafProfileId, SigningProfileId(lane), user.Id));
            Assert.Equal(ErrorCodes.CsrSignatureInvalid, spoiled.Code);
        }
        Assert.DoesNotContain(lane.W.Db.CertificateRequests, r => r.Subject.Contains("device-11"));

        var pem = CompositeLane.Pem(csr);
        await requests.UploadCsrAsync(pem, lane.W.LeafProfileId, SigningProfileId(lane), user.Id);
        var stored = lane.W.Db.CertificateRequests.Single(r => r.CSR == pem);
        Assert.Equal(algorithm, stored.KeyAlgorithm);
        Assert.Equal(algorithm, stored.SignatureAlgorithm);
    }

    // ── A key that names a composite algorithm and does not decode ──────────────────────────

    /// <summary>
    /// ACME and EST refuse a CSR whose key names a composite algorithm and does not decode as a
    /// request that cannot be read: <c>badCSR</c> at ACME, 400 at EST. The decoder's own exception,
    /// which neither controller answers, does not reach them.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(Rsa2048Composite)]
    public async Task Acme_and_est_refuse_a_composite_key_that_does_not_decode(string algorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(CompositeLane.MlDsa65EcdsaP384, [algorithm], "ACME", "EST");
        const string name = "device-12.example.test";
        var csr = CsrOverATruncatedKey(algorithm, name);
        Assert.Throws<Org.BouncyCastle.Security.InvalidKeyException>(() => KeyCodec.PublicKeyOf(csr));
        var certificatesBefore = lane.W.Db.Certificates.Count();

        var order = new AcmeOrderEntity
        {
            AccountId = Guid.NewGuid(), Status = nameof(AcmeOrderStatus.Ready),
            IdentifiersJson = System.Text.Json.JsonSerializer.Serialize(new List<AcmeIdentifier> { new() { Type = "dns", Value = name } }),
            ExpiresAt = DateTime.UtcNow.AddHours(24), CreatedAt = DateTime.UtcNow, CaLabel = lane.Ca.Label,
        };
        lane.W.Db.AcmeOrders.Add(order);
        lane.W.Db.SaveChanges();
        var acme = new AcmeOrderService(lane.W.Db, PostQuantumWorld.NoAudit(), lane.Pipeline, new AllowingCaa());
        var atAcme = await Assert.ThrowsAsync<InvalidRequestException>(
            () => acme.FinalizeAsync(order.Id, CompositeProtocols.Base64Url(csr), "https://ca.lab.example", lane.Ca));
        Assert.Equal(ErrorCodes.CsrUnreadable, atAcme.Code);
        Assert.True(AcmeOrderService.RefusesTheCsr(atAcme));
        Assert.False(AcmeOrderService.RefusesTheCsr(new InvalidRequestException("another refusal")));
        Assert.Equal(nameof(AcmeOrderStatus.Invalid), lane.W.Db.AcmeOrders.Single(o => o.Id == order.Id).Status);

        var atEst = await Assert.ThrowsAsync<InvalidRequestException>(() => EnrollAsync(lane, csr, name));
        Assert.Equal(400, atEst.Status);

        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
        Assert.Empty(lane.W.Db.CertificateRequests.Where(r => r.Subject.Contains("device-12")).ToList());
    }

    private sealed class AllowingCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    // ── Profiles ────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A profile that restricts key algorithms takes a composite key by its one name: a composite
    /// the lists do not name is refused with the typed profile refusal (400 at the API and at EST,
    /// the order's own refusal at ACME, not a fault), whichever of the certificate profile and
    /// the signing profile leaves it out.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, "certificate profile")]
    [InlineData(CompositeProtocolLane.ClassicalCa, "signing profile")]
    public async Task A_profile_that_does_not_name_a_composite_algorithm_refuses_it(string caAlgorithm, string refusedBy)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [], "EST", "ACME");
        const string name = "device-13.example.test";
        var certificatesBefore = lane.W.Db.Certificates.Count();
        var csr = CompositeLane.Csr(CompositeLane.Keys(CompositeLane.MlDsa44EcdsaP256), name);

        var refused = await Assert.ThrowsAsync<ProfileValidationException>(() => EnrollAsync(lane, csr, name));

        Assert.Equal("Key algorithm", refused.Parameter);
        Assert.Equal(CompositeLane.MlDsa44EcdsaP256, refused.SuppliedValue);
        Assert.Contains(refusedBy, refused.Message);
        Assert.Equal(400, refused.Status);

        // AcmeOrderController answers a RequestValidationException that is not of the CSR itself 403 orderNotReady.
        var order = new AcmeOrderEntity
        {
            AccountId = Guid.NewGuid(), Status = nameof(AcmeOrderStatus.Ready),
            IdentifiersJson = System.Text.Json.JsonSerializer.Serialize(new List<AcmeIdentifier> { new() { Type = "dns", Value = name } }),
            ExpiresAt = DateTime.UtcNow.AddHours(24), CreatedAt = DateTime.UtcNow, CaLabel = lane.Ca.Label,
        };
        lane.W.Db.AcmeOrders.Add(order);
        lane.W.Db.SaveChanges();
        var acme = new AcmeOrderService(lane.W.Db, PostQuantumWorld.NoAudit(), lane.Pipeline, new AllowingCaa());
        var atAcme = await Assert.ThrowsAsync<ProfileValidationException>(
            () => acme.FinalizeAsync(order.Id, CompositeProtocols.Base64Url(csr), "https://ca.lab.example", lane.Ca));
        Assert.Equal(CompositeLane.MlDsa44EcdsaP256, atAcme.SuppliedValue);
        Assert.Equal(nameof(AcmeOrderStatus.Invalid), lane.W.Db.AcmeOrders.Single(o => o.Id == order.Id).Status);

        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
    }

    /// <summary>
    /// A profile that restricts nothing takes a composite key as it takes every other: with the
    /// certificate profile's lists and the signing profile's list empty, no composite name is
    /// written anywhere and the certificate is issued.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa44EcdsaP256)]
    public async Task An_unrestricted_profile_accepts_a_composite_key(string algorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(CompositeProtocolLane.ClassicalCa, [], "EST");
        var signing = lane.W.Db.SigningProfiles.Single(p => p.IssuerId == lane.Ca.CertificateId);
        signing.AllowedAlgorithms = "[]";
        lane.W.Db.SaveChanges();
        var leafProfile = lane.W.Db.CertProfiles.Single(p => p.Id == lane.W.LeafProfileId);
        Assert.Equal("[]", leafProfile.AllowedKeyAlgorithms);
        Assert.Equal("[]", leafProfile.AllowedKeySizes);
        Assert.Equal("[]", leafProfile.AllowedSignatureAlgorithms);
        const string name = "device-14.example.test";
        var keys = CompositeLane.Keys(algorithm);

        var answer = await EnrollAsync(lane, CompositeLane.Csr(keys, name), name);

        lane.AssertIssued(Assert.Single(CompositeProtocols.CertificatesIn(answer), c => c.GetBasicConstraints() < 0), keys, algorithm);
    }

    /// <summary>
    /// The smallest RSA size a certificate profile names holds for the RSA half of a composite
    /// key, at upload and at issuance. Under a 3072-bit minimum MLDSA44-RSA2048-PSS-SHA256 is
    /// refused though the profile names the algorithm, and a composite with another classical
    /// half is issued; once the profile names no RSA size it sets no minimum.
    /// </summary>
    [Fact]
    public async Task A_profiles_rsa_minimum_holds_for_the_rsa_half_of_a_composite_key()
    {
        var lane = await CompositeProtocolLane.CreateAsync(CompositeProtocolLane.ClassicalCa, [Rsa2048Composite, CompositeLane.MlDsa65EcdsaP384], "EST");
        var leafProfile = lane.W.Db.CertProfiles.Single(p => p.Id == lane.W.LeafProfileId);
        leafProfile.AllowedKeyAlgorithms = System.Text.Json.JsonSerializer.Serialize(new[] { "RSA", "ECDSA", Rsa2048Composite, CompositeLane.MlDsa65EcdsaP384 });
        leafProfile.AllowedKeySizes = "[\"3072\",\"4096\",\"P-256\",\"P-384\"]";
        lane.W.Db.SaveChanges();
        const string name = "device-15.example.test";
        var keys = CompositeLane.Keys(Rsa2048Composite);
        var csr = CompositeLane.Csr(keys, name);
        var (requests, user) = Requests(lane);

        var atUpload = await Assert.ThrowsAsync<ProfileValidationException>(
            () => requests.UploadCsrAsync(CompositeLane.Pem(csr), lane.W.LeafProfileId, SigningProfileId(lane), user.Id));
        var atIssuance = await Assert.ThrowsAsync<ProfileValidationException>(() => EnrollAsync(lane, csr, name));
        foreach (var refused in new[] { atUpload, atIssuance })
        {
            Assert.Contains("RSA half of " + Rsa2048Composite, refused.Parameter);
            Assert.Equal("2048", refused.SuppliedValue);
            Assert.Equal(["RSA 3072 or larger"], refused.AllowedValues);
        }
        Assert.DoesNotContain(lane.W.Db.Certificates, c => c.SubjectDN.Contains("device-15"));

        var otherKeys = CompositeLane.Keys(CompositeLane.MlDsa65EcdsaP384);
        var other = await EnrollAsync(lane, CompositeLane.Csr(otherKeys, "device-16.example.test"), "device-16.example.test");
        lane.AssertIssued(Assert.Single(CompositeProtocols.CertificatesIn(other), c => c.GetBasicConstraints() < 0), otherKeys, CompositeLane.MlDsa65EcdsaP384);

        leafProfile.AllowedKeySizes = "[\"P-256\",\"P-384\"]";
        lane.W.Db.SaveChanges();
        var answer = await EnrollAsync(lane, csr, name);
        lane.AssertIssued(Assert.Single(CompositeProtocols.CertificatesIn(answer), c => c.GetBasicConstraints() < 0), keys, Rsa2048Composite);
    }

    [Theory]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", "[\"3072\",\"4096\"]", true)]
    [InlineData("MLDSA44-RSA2048-PKCS15-SHA256", "[\"4096\",\"3072\",\"P-256\"]", true)]
    [InlineData("id-MLDSA44-RSA2048-PSS-SHA256", "[\"3072\"]", true)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", "[\"3072\",\"4096\"]", false)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", "[\"4096\"]", true)]
    [InlineData("MLDSA87-RSA4096-PSS-SHA512", "[\"4096\"]", false)]
    [InlineData("MLDSA65-RSA4096-PSS-SHA512", "[\"2048\",\"8192\"]", false)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", "[]", false)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", "[\"P-256\",\"P-384\"]", false)]
    [InlineData("MLDSA65-ECDSA-P384-SHA512", "[\"4096\"]", false)]
    [InlineData("MLDSA65-Ed25519-SHA512", "[\"4096\"]", false)]
    [InlineData("ML-DSA-65", "[\"4096\"]", false)]
    [InlineData("RSA", "[\"4096\"]", false)]
    public void The_rsa_half_of_a_composite_is_held_to_the_smallest_rsa_size_a_profile_names(string algorithm, string allowedKeySizes, bool refused)
    {
        var sizes = System.Text.Json.JsonSerializer.Deserialize<List<string>>(allowedKeySizes)!;
        var profile = new ModularCA.Core.Models.EffectiveCertProfile { AllowedKeySizes = allowedKeySizes };
        var validation = new IssuanceValidationService(InMemoryDbContextFactory.Create(), NullLogger<IssuanceValidationService>.Instance);
        // RSA itself is held to the list by membership, which is not this rule's to decide.
        var keySize = algorithm == "RSA" ? "4096" : string.Empty;

        if (refused)
        {
            Assert.Throws<ProfileValidationException>(() => IssuanceValidationService.EnsureCompositeRsaHalfMeetsMinimum(algorithm, sizes));
            Assert.Throws<ProfileValidationException>(() => validation.ValidateAgainstCertProfile(algorithm, keySize, algorithm, profile));
        }
        else
        {
            IssuanceValidationService.EnsureCompositeRsaHalfMeetsMinimum(algorithm, sizes);
            validation.ValidateAgainstCertProfile(algorithm, keySize, algorithm, profile);
        }
    }

    /// <summary>The system's minimum RSA key size holds for the RSA half of a composite key, under the rule's own name.</summary>
    [Theory]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", 3072, true)]
    [InlineData("MLDSA44-RSA2048-PKCS15-SHA256", 3072, true)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", 2048, false)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", 3072, false)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", 4096, true)]
    [InlineData("MLDSA65-ECDSA-P384-SHA512", 4096, false)]
    [InlineData("ML-DSA-65", 4096, false)]
    public void The_system_rsa_minimum_holds_for_the_rsa_half_of_a_composite_key(string algorithm, int minimum, bool refused)
    {
        var policy = new CertPolicyService(
            new SystemConfig { CertPolicy = new CertPolicyConfig { Enabled = true, MinRsaKeySize = minimum } },
            NullLogger<CertPolicyService>.Instance);

        var violations = policy.Evaluate(new CertificateIssuanceContext
        {
            KeyAlgorithm = algorithm, KeySize = string.Empty, SignatureAlgorithm = algorithm,
            NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(30),
            SubjectDn = "CN=device-17.example.test", SubjectAlternativeNames = ["DNS:device-17.example.test"],
        });

        var rsa = violations.Where(v => v.Rule == "MinRsaKeySize").ToList();
        if (!refused)
        {
            Assert.Empty(rsa);
            return;
        }
        var violation = Assert.Single(rsa);
        Assert.Equal("Error", violation.Severity);
        Assert.Contains("RSA half of " + algorithm, violation.Message);
    }

    // ── CMC ─────────────────────────────────────────────────────────────────────────────────

    /// <summary>A CMC request as Windows builds one: a PKIData with one PKCS#10, signed by <paramref name="signingKey"/> under a key identifier.</summary>
    private static CmsSignedDataGenerator CmcSignedBy(AsymmetricKeyParameter signingKey)
    {
        var generator = new CmsSignedDataGenerator();
        generator.AddSigner(signingKey, [1, 2, 3, 4], CmsSignedDataGenerator.DigestSha256);
        return generator;
    }

    private static byte[] Cmc(CmsSignedDataGenerator generator, byte[] pkcs10Der)
    {
        var tcr = new DerSequence(DerInteger.ValueOf(1), Asn1Object.FromByteArray(pkcs10Der));
        var pkiData = new DerSequence(new DerSequence(), new DerSequence(new DerTaggedObject(false, 0, tcr)), new DerSequence(), new DerSequence());
        return generator.Generate(new CmsProcessableByteArray(new DerObjectIdentifier(CmcRequests.PkiDataOid), pkiData.GetDerEncoded()), true).GetEncoded();
    }

    /// <summary>
    /// A CMC request is a CMS SignedData the new key signs, and no standard defines a composite
    /// signature in CMS. One that asks to certify a composite key is refused with the parse
    /// refusal the enrollment endpoint answers as its own fault message, whoever signed the
    /// wrapper; and so is one whose PKCS#10 names a composite algorithm over a key that does not
    /// decode, which used to leave as the decoder's exception.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(Rsa2048Composite)]
    public void A_cmc_request_over_a_composite_key_is_refused_as_a_request(string algorithm)
    {
        var wrapperKey = CompositeLane.Keys(CompositeLane.EcdsaP256).Private;
        var csr = CompositeLane.Csr(CompositeLane.Keys(algorithm), "ws-042.example.test");

        var composite = Assert.Throws<WstepMessages.WstepParseException>(() => CmcRequests.Unwrap(Cmc(CmcSignedBy(wrapperKey), csr.GetDerEncoded())));
        Assert.Contains(algorithm, composite.Message);
        Assert.Contains("no standard defines a composite signature in CMS", composite.Message);

        var undecodable = Assert.Throws<WstepMessages.WstepParseException>(
            () => CmcRequests.Unwrap(Cmc(CmcSignedBy(wrapperKey), CsrOverATruncatedKey(algorithm, "ws-042.example.test").GetDerEncoded())));
        Assert.Contains("not readable", undecodable.Message);
    }

    /// <summary>
    /// A renewal whose old certificate holds a composite key, with a wrapper signer that claims
    /// that certificate: the signer cannot be verified under a composite key, so the request is
    /// reported as a renewal the old certificate did not sign, and no exception leaves.
    /// </summary>
    [Fact]
    public void A_cmc_renewal_naming_a_composite_certificate_is_reported_as_not_signed_by_it()
    {
        var oldKeys = CompositeLane.Keys(CompositeLane.MlDsa65EcdsaP384);
        var old = CompositeSignerContractTests.SelfSignedCa("ws-043.example.test", oldKeys.Public, CompositeLane.SignatureFactory(oldKeys.Private));
        var newKeys = CompositeLane.Keys(CompositeLane.EcdsaP256);
        var attributes = new DerSet(new AttributePkcs(new DerObjectIdentifier(CmcRequests.RenewalCertificateOid),
            new DerSet(Asn1Object.FromByteArray(old.GetEncoded()))));
        var csr = new Pkcs10CertificationRequest(CompositeLane.SignatureFactory(newKeys.Private),
            new Org.BouncyCastle.Asn1.X509.X509Name("CN=ws-043.example.test"), KeyCodec.SubjectPublicKeyInfoOf(newKeys.Public), attributes);
        var generator = CmcSignedBy(newKeys.Private);
        // Claims the composite certificate by issuer and serial; the signature is another key's.
        generator.AddSigner(CompositeLane.Keys(CompositeLane.EcdsaP256).Private, old, CmsSignedDataGenerator.DigestSha256);

        var unwrapped = CmcRequests.Unwrap(Cmc(generator, csr.GetDerEncoded()));

        Assert.NotNull(unwrapped.Renewal);
        Assert.False(unwrapped.Renewal!.SignedByOldCertificate);
        Assert.Equal(old.GetEncoded(), unwrapped.Renewal.OldCertificateDer);
    }
}
