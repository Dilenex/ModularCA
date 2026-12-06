using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Journal;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Journal;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// What a CA with a Composite ML-DSA key (RFC 10073) does after it has issued (roadmap Q3.6):
/// its certificate is renewed over the same key, a certificate it issued is reissued and revoked,
/// the issuer checks find it by its composite key, and the signer's journal records each of
/// these and still verifies. Through the product's own services over the in-process signer;
/// <see cref="CompositeRemoteCaLifecycleTests"/> runs the same tests with the keys behind the gRPC signer.
/// </summary>
public class CompositeCaLifecycleTests
{
    /// <summary>The hierarchy a test runs under: over the in-process signer here, over the gRPC signer in the remote lane.</summary>
    internal virtual Task<CompositeWorld> WorldAsync(string rootAlgorithm, SignerJournal? journal = null)
        => CompositeWorld.CreateAsync(rootAlgorithm, journal: journal);

    private static SignerJournal JournalOver(JournalSandbox sandbox)
        => new(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);

    private static CrlService Crls(CompositeWorld world)
        => new(world.W.Db, world.W.World.Keystore, NullLogger<CrlService>.Instance, new RecordingAuditService(),
            InstanceCeremonyEndpointTests.Fake<ICaServiceUrlService>.Create(), InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), world.W.Signer);

    private static CaCertificateRenewalService Renewal(CompositeWorld world)
        => new(world.W.Db, world.W.Signer, world.W.World.Keystore,
            InstanceCeremonyEndpointTests.Fake<ICaServiceUrlService>.Create(), Crls(world), NullLogger<CaCertificateRenewalService>.Instance);

    private static CertificateRevocationService Revocation(CompositeWorld world)
        => new(world.W.Db, world.W.World.Keystore, new CertificateStore(world.W.Db),
            InstanceCeremonyEndpointTests.Fake<INotificationService>.Create(), Crls(world), NullLogger<CertificateRevocationService>.Instance, null, new RecordingAuditService());

    /// <summary>Renews <paramref name="ca"/> for <paramref name="years"/> with no ceremony, as a scope that waives ceremonies does.</summary>
    private static async Task<CaRenewalResult> RenewAsync(CompositeWorld world, CertificateAuthorityEntity ca, int years)
    {
        var renewal = Renewal(world);
        var plan = await renewal.PlanAsync(ca.Id, years, DateTime.UtcNow);
        return await renewal.RenewAsync(ca.Id, plan.NotAfter, null, "tester");
    }

    /// <summary>
    /// Issues a leaf for <paramref name="name"/> under <paramref name="ca"/>'s current certificate,
    /// from a request over <paramref name="keys"/> (a fresh P-256 key when null). Returns the certificate and its row.
    /// </summary>
    private static async Task<(X509Certificate Certificate, CertificateEntity Row)> LeafAsync(CompositeWorld world, CertificateAuthorityEntity ca, string name,
        Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair? keys = null)
    {
        var current = world.Reload(ca);
        var pem = CompositeLane.Pem(CompositeLane.Csr(keys ?? CompositeLane.Keys(CompositeLane.EcdsaP256), name));
        var (requests, user) = world.Requests();
        world.W.Db.ChangeTracker.Clear();
        var signing = world.W.Db.SigningProfiles.Single(p => p.IssuerId == current.CertificateId);
        await requests.UploadCsrAsync(pem, world.W.LeafProfileId, signing.Id, user.Id);
        var request = world.W.Db.CertificateRequests.Single(r => r.CSR == pem);
        request.Status = "Approved";
        world.W.Db.SaveChanges();
        var certificate = CertificateUtil.ParseFromPem((await world.W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30))).Pem);
        var serial = CertificateUtil.FormatSerialNumber(certificate.SerialNumber);
        world.W.Db.ChangeTracker.Clear();
        return (certificate, world.W.Db.Certificates.AsNoTracking().Single(c => c.SerialNumber == serial));
    }

    private static byte[] Spki(X509Certificate certificate) => certificate.CertificateStructure.SubjectPublicKeyInfo.GetEncoded(Asn1Encodable.Der);

    private static byte[] KeyHash(X509Certificate certificate) => SHA256.HashData(Spki(certificate));

    private static X509Certificate Stored(CompositeWorld world, Guid? certificateId)
    {
        using var db = world.W.World.OpenDb();
        return new X509Certificate(db.Certificates.Single(c => c.CertificateId == certificateId).RawCertificate);
    }

    /// <summary>The certificate a journal record holds, rebuilt from its to-be-signed bytes and its signature.</summary>
    private static byte[] Rebuilt(CertificatePayload payload)
    {
        var tbs = TbsCertificateStructure.GetInstance(Asn1Object.FromByteArray(payload.Tbs));
        return new DerSequence(tbs, tbs.Signature, new DerBitString(payload.Signature)).GetDerEncoded();
    }

    /// <summary>What the responder of the issuing CA answers for <paramref name="serial"/>, asked with <paramref name="issuer"/> as the CA certificate.</summary>
    private static async Task<object?> OcspStatusAsync(CompositeWorld world, X509Certificate issuer, BigInteger serial)
    {
        using var db = world.W.World.OpenDb();
        var responder = new OcspResponderService(db, world.W.World.Keystore, NullLogger<OcspResponderService>.Instance,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), world.W.Signer);
        var requests = new OcspReqGenerator();
#pragma warning disable CS0618 // The responder uses the same overload.
        requests.AddRequest(new CertificateID(CertificateID.HashSha1, issuer, serial));
#pragma warning restore CS0618
        var response = new OcspResp(await responder.ProcessOcspRequestAsync(requests.Generate().GetEncoded(), world.Issuing.Label, new OcspProcessingResult()));
        Assert.Equal(OcspRespStatus.Successful, response.Status);
        return Assert.Single(((BasicOcspResp)response.GetResponseObject()).Responses).GetCertStatus();
    }

    // ── Renewal ─────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A composite root renews itself and a composite intermediate is renewed by its parent, each
    /// over the key it has: the new certificate carries the same composite key, is signed with
    /// the signing CA's composite algorithm, and what was issued before and after verifies under
    /// either certificate's key. The journal holds a record of each renewal and verifies.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task A_composite_root_and_a_composite_intermediate_are_renewed_over_the_same_keys(string algorithm)
    {
        using var sandbox = new JournalSandbox();
        X509Certificate rootBefore, rootAfter, issuingBefore, issuingAfter, leafBefore, leafAfter;
        await using (var journal = JournalOver(sandbox))
        {
            var world = await WorldAsync(algorithm, journal);
            rootBefore = world.RootCertificate;
            issuingBefore = world.IssuingCertificate;
            var oldRootId = world.Root.CertificateId!.Value;
            var oldIssuingId = world.Issuing.CertificateId!.Value;
            (leafBefore, _) = await LeafAsync(world, world.Issuing, "before-renewal.example.test");

            // The root, by its own key.
            var rootResult = await RenewAsync(world, world.Root, years: 20);
            rootAfter = rootResult.Certificate;

            Assert.Equal(Spki(rootBefore), Spki(rootAfter));
            CompositeLane.AssertSubjectKey(algorithm, rootAfter);
            CompositeLane.AssertSignedWith(algorithm, rootAfter);
            Assert.Equal(rootBefore.SubjectDN.GetEncoded(), rootAfter.SubjectDN.GetEncoded());
            Assert.Equal(rootAfter.SubjectDN.GetEncoded(), rootAfter.IssuerDN.GetEncoded());
            Assert.NotEqual(rootBefore.SerialNumber, rootAfter.SerialNumber);
            Assert.True(rootAfter.NotAfter > rootBefore.NotAfter);
            SignatureVerification.VerifyCertificate(rootAfter, KeyCodec.PublicKeyOf(rootBefore));
            Assert.Equal(int.MaxValue, rootAfter.GetBasicConstraints());

            // The intermediate, by its parent, under the parent's renewed certificate.
            var issuingResult = await RenewAsync(world, world.Issuing, years: 8);
            issuingAfter = issuingResult.Certificate;

            Assert.Equal(Spki(issuingBefore), Spki(issuingAfter));
            CompositeLane.AssertSubjectKey(algorithm, issuingAfter);
            CompositeLane.AssertSignedWith(algorithm, issuingAfter);
            Assert.Equal(issuingBefore.SubjectDN.GetEncoded(), issuingAfter.SubjectDN.GetEncoded());
            Assert.Equal(rootAfter.SubjectDN.GetEncoded(), issuingAfter.IssuerDN.GetEncoded());
            Assert.NotEqual(issuingBefore.SerialNumber, issuingAfter.SerialNumber);
            Assert.True(issuingAfter.NotAfter > issuingBefore.NotAfter && issuingAfter.NotAfter <= rootAfter.NotAfter);
            Assert.Equal(0, issuingAfter.GetBasicConstraints());
            SignatureVerification.VerifyCertificate(issuingAfter, KeyCodec.PublicKeyOf(rootAfter));
            SignatureVerification.VerifyCertificate(issuingAfter, KeyCodec.PublicKeyOf(rootBefore));
            Assert.False(CompositeLane.Verifies(issuingAfter, KeyCodec.PublicKeyOf(issuingAfter)));

            // The rows: each CA points at its new certificate, and its history has both under one key id.
            using (var db = world.W.World.OpenDb())
            {
                foreach (var (ca, oldId, renewed, certificate) in new[]
                         {
                             (world.Root, oldRootId, rootResult.Renewed, rootAfter),
                             (world.Issuing, oldIssuingId, issuingResult.Renewed, issuingAfter),
                         })
                {
                    var row = db.CertificateAuthorities.Single(c => c.Id == ca.Id);
                    Assert.Equal(renewed.CertificateId, row.CertificateId);
                    Assert.False(db.Certificates.Single(c => c.CertificateId == oldId).Revoked);
                    var history = db.CaCertificates.Where(h => h.CertificateAuthorityId == ca.Id).OrderBy(h => h.ActivatedAt).ToList();
                    Assert.Equal(new[] { oldId, renewed.CertificateId }, history.Select(h => h.CertificateId).ToArray());
                    Assert.Equal(new[] { CaCertificateEntity.OriginInitial, CaCertificateEntity.OriginRenewal }, history.Select(h => h.Origin).ToArray());
                    Assert.Equal(Convert.ToHexStringLower(KeyHash(certificate)), history[1].KeyId);
                    Assert.Equal(history[0].KeyId, history[1].KeyId);
                    Assert.Equal(new[] { oldId, renewed.CertificateId }.OrderBy(x => x),
                        (await ModularCA.Core.Helpers.IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, renewed.CertificateId, certificate)).OrderBy(x => x));
                }
            }

            // The signer serves each key under the new certificate, and the CA goes on issuing.
            var keys = await world.W.Signer.ListKeysAsync(SigningContext.ForCa("test", SigningPurpose.Certificate, world.Issuing.Id, world.Issuing.SpaceId));
            Assert.Contains(keys, k => k.Kind == KeyKind.Ca && k.Key.CertificateId == issuingResult.Renewed.CertificateId);
            Assert.DoesNotContain(keys, k => k.Key.CertificateId == oldIssuingId);
            CertificateEntity leafAfterRow;
            (leafAfter, leafAfterRow) = await LeafAsync(world, world.Issuing, "after-renewal.example.test");
            Assert.Equal(issuingResult.Renewed.CertificateId, leafAfterRow.IssuerCertificateId);
            foreach (var leaf in new[] { leafBefore, leafAfter })
            {
                CompositeLane.AssertSignedWith(algorithm, leaf);
                SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(issuingBefore));
                SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(issuingAfter));
            }

            // The delegated responder was issued under the earlier certificate and still answers, asked under either.
            var responderCert = Stored(world, world.Reload(world.Issuing).OcspResponderCertificateId);
            Assert.Null(OcspResponderRules.IssuerProblem(responderCert, issuingAfter));
            Assert.Null(await OcspStatusAsync(world, issuingBefore, leafAfter.SerialNumber));
            Assert.Null(await OcspStatusAsync(world, issuingAfter, leafBefore.SerialNumber));
        }

        // The journal: a record of each renewed certificate under the key that signed it, and the chain verifies.
        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        Assert.True(verification.Checkpoints > 0);
        var certificates = sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate)
            .Select(r => CertificatePayload.Decode(r.Record.Payload)).ToList();
        foreach (var (renewed, signerCertificate) in new[] { (rootAfter, rootBefore), (issuingAfter, rootAfter) })
        {
            var payload = certificates.Single(c => new BigInteger(1, c.Serial).Equals(renewed.SerialNumber));
            Assert.Equal(renewed.GetEncoded(), Rebuilt(payload));
            Assert.True(payload.IsCa);
            Assert.Equal(KeyHash(signerCertificate), payload.CaKey);
            Assert.True(payload.Signature.Length > CompositeLane.Algorithm(algorithm).MlDsaSignatureLength);
        }
        foreach (var leaf in new[] { leafBefore, leafAfter })
            Assert.Equal(KeyHash(issuingBefore), certificates.Single(c => new BigInteger(1, c.Serial).Equals(leaf.SerialNumber)).CaKey);
    }

    /// <summary>
    /// The signer renews a composite CA's certificate only over the key that CA has: a
    /// certificate offered as a renewal with another composite key as its subject key is refused.
    /// </summary>
    [Fact]
    public async Task A_renewal_over_another_composite_key_is_refused_by_the_signer()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = await WorldAsync(algorithm);
        var current = world.RootCertificate;
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(0x51A7));
        generator.SetIssuerDN(current.SubjectDN);
        generator.SetSubjectDN(current.SubjectDN);
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        generator.SetNotAfter(DateTime.UtcNow.AddYears(12));
        generator.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(CompositeLane.Keys(algorithm).Public));
        var extensions = current.CertificateStructure.TbsCertificate.Extensions;
        foreach (var oid in extensions.GetExtensionOids())
            generator.AddExtension(oid, extensions.GetExtension(oid).IsCritical, extensions.GetExtension(oid).GetParsedValue());
        var signatureAlgorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(current));
        var context = SigningContext.ForCa(nameof(CompositeCaLifecycleTests), SigningPurpose.CaCertificateRenewal, world.Root.Id, world.Root.SpaceId);

        var refused = Assert.Throws<SigningRefusedException>(() => generator.Generate(
            new SigningServiceSignatureFactory(world.W.Signer, new KeyRef(world.Root.CertificateId!.Value), signatureAlgorithm, context)));

        Assert.Equal(SigningRefusalReason.EvidenceRequired, refused.Reason);
        Assert.Contains("the key of no CA's current certificate", refused.Message, StringComparison.Ordinal);
    }

    // ── Re-key ──────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A classical intermediate (ECDSA P-384) under a composite root is re-keyed to ML-DSA-65 and
    /// to a composite key (<c>docs/plans/ca-rekey-design.md</c>, slice 2): the root's composite
    /// key certifies the new key under <see cref="SigningPurpose.CaRekey"/>; once activated the CA
    /// issues under the new key, its new OCSP responder has an ML-DSA key of the new key's level,
    /// the earlier ECDSA key signs no leaf and still signs its CRL, and the signer lists both keys
    /// with their states. Over the gRPC signer in <see cref="CompositeRemoteCaLifecycleTests"/>.
    /// </summary>
    [Theory]
    [InlineData(Pq.MlDsa65)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    public async Task A_classical_intermediate_under_a_composite_root_is_rekeyed_to_a_post_quantum_key(string algorithm)
    {
        var world = await WorldAsync(CompositeLane.MlDsa65EcdsaP384);
        var rootCertificate = world.RootCertificate;
        world.W.Db.ChangeTracker.Clear();
        var classical = await world.W.Creation.CreateIntermediateAsync(world.Root, world.W.Db.Certificates.Single(c => c.CertificateId == world.Root.CertificateId),
            "Classical Issuing", "Example Lab", null, null, null, "US", "ECDSA", 384, 3, null, world.W.SpaceId);
        using (var db = world.W.World.OpenDb())
        {
            db.CaServiceUrls.Single(u => u.CaCertificateId == classical.CertificateId).PublicBaseUrl = "http://pki.example.test";
            db.SaveChanges();
        }
        var oldHead = classical.CertificateId!.Value;
        var oldCertificate = Stored(world, oldHead);
        var (leafBefore, _) = await LeafAsync(world, classical, "before-rekey.example.test");

        CaRekeyService Rekey()
        {
            world.W.Db.ChangeTracker.Clear();
            return new CaRekeyService(world.W.Db, world.W.Signer, world.W.World.Keystore, new CaServiceUrlService(world.W.Db),
                InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), world.W.Creation, NullLogger<CaRekeyService>.Instance);
        }
        var plan = await Rekey().PlanAsync(classical.Id, algorithm, 0, 2, DateTime.UtcNow);
        var staged = await Rekey().StageAsync(classical.Id, plan.ToParameters(false, null), null, "tester");
        var activation = await Rekey().ActivateAsync(classical.Id, "tester");

        Assert.Empty(activation.Incomplete);
        var newCertificate = staged.Certificate;
        Assert.Equal(staged.Head.CertificateId, world.Reload(classical).CertificateId);
        Assert.Equal(oldCertificate.SubjectDN.GetEncoded(), newCertificate.SubjectDN.GetEncoded());
        CompositeLane.AssertSignedWith(CompositeLane.MlDsa65EcdsaP384, newCertificate);
        SignatureVerification.VerifyCertificate(newCertificate, KeyCodec.PublicKeyOf(rootCertificate));
        if (CompositeMlDsaAlgorithm.FindByName(algorithm) is not null)
            CompositeLane.AssertSubjectKey(algorithm, newCertificate);
        else
            Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(newCertificate)).Parameters.Name, ignoreCase: true);

        // The CA issues under the new key; the earlier leaf still verifies under the earlier key.
        var (leafAfter, leafAfterRow) = await LeafAsync(world, classical, "after-rekey.example.test");
        Assert.Equal(staged.Head.CertificateId, leafAfterRow.IssuerCertificateId);
        SignatureVerification.VerifyCertificate(leafAfter, KeyCodec.PublicKeyOf(newCertificate));
        SignatureVerification.VerifyCertificate(leafBefore, KeyCodec.PublicKeyOf(oldCertificate));
        if (CompositeMlDsaAlgorithm.FindByName(algorithm) is not null)
            CompositeLane.AssertSignedWith(algorithm, leafAfter);

        // The new responder's key is ML-DSA of the new key's level.
        var responder = Stored(world, world.Reload(classical).OcspResponderCertificateId);
        Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(responder)).Parameters.Name, ignoreCase: true);
        SignatureVerification.VerifyCertificate(responder, KeyCodec.PublicKeyOf(newCertificate));

        // The earlier key signs no leaf, and signs its CRL.
        var leafTbs = Signer.TypedSigningData.Certificate(oldCertificate.SubjectDN, CompositeLane.Keys(CompositeLane.EcdsaP256).Public, SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(oldCertificate)));
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => world.W.Signer.SignAsync(new KeyRef(oldHead), SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(oldCertificate)), leafTbs,
            SigningContext.ForCa(nameof(CompositeCaLifecycleTests), SigningPurpose.Certificate, classical.Id, classical.SpaceId)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, refused.Reason);
        var oldRow = world.W.Db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == classical.Id);
        oldRow.CertificateId = oldHead;
        SignatureVerification.VerifyCrl(CompositeCrlTests.Sign(world.W.Signer, oldRow, oldCertificate, number: 7, baseNumber: null), KeyCodec.PublicKeyOf(oldCertificate));

        var keys = await world.W.Signer.ListKeysAsync(SigningContext.ForCa(nameof(CompositeCaLifecycleTests), SigningPurpose.Certificate, classical.Id, classical.SpaceId));
        Assert.Equal(CaKeyGenerationEntity.StateActive, Assert.Single(keys, k => k.Key.CertificateId == staged.Head.CertificateId).State);
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, Assert.Single(keys, k => k.Key.CertificateId == oldHead).State);
    }

    // ── Reissue ─────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A certificate a composite CA issued is reissued from the request it was issued from: the
    /// new certificate carries the same subject key (composite, ML-DSA or classical), has a serial
    /// of its own and chains to the composite root, and the certificate it replaces is marked.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, Pq.MlDsa65)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.EcdsaP256)]
    [InlineData(CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Ed25519)]
    public async Task A_certificate_of_a_composite_ca_is_reissued_over_the_same_subject_key(string caAlgorithm, string subjectAlgorithm)
    {
        var world = await WorldAsync(caAlgorithm);
        var keys = CompositeLane.Keys(subjectAlgorithm);
        var (first, firstRow) = await LeafAsync(world, world.Issuing, "device-10.example.test", keys);

        var result = await world.W.Issuance.ReissueCertificateAsync(firstRow.CertificateId, null, null, null, DateTime.UtcNow.AddDays(60));
        var reissued = CertificateUtil.ParseFromPem(result.Pem);

        Assert.NotEqual(first.SerialNumber, reissued.SerialNumber);
        Assert.True(PublicKeyEquality.Same(keys.Public, KeyCodec.PublicKeyOf(reissued)));
        Assert.Equal(Spki(first), Spki(reissued));
        Assert.Equal(first.SubjectDN.GetEncoded(), reissued.SubjectDN.GetEncoded());
        Assert.True(reissued.NotAfter > first.NotAfter);
        world.AssertChains(reissued);
        if (CompositeMlDsaAlgorithm.FindByName(subjectAlgorithm) is not null)
            CompositeLane.AssertSubjectKey(subjectAlgorithm, reissued);

        using var db = world.W.World.OpenDb();
        var previous = db.Certificates.Single(c => c.CertificateId == firstRow.CertificateId);
        Assert.True(previous.IsReissued);
        Assert.True(previous.Revoked);
        Assert.Equal(nameof(RevocationReason.Superseded), previous.RevocationReason);
        var serial = CertificateUtil.FormatSerialNumber(reissued.SerialNumber);
        var row = db.Certificates.Single(c => c.SerialNumber == serial);
        Assert.Equal(world.Issuing.CertificateId, row.IssuerCertificateId);
        Assert.False(row.Revoked);
        var requests = db.CertificateRequests.Where(r => r.IssuedCertificateId == row.CertificateId).ToList();
        Assert.NotEmpty(requests);
        if (subjectAlgorithm != CompositeLane.EcdsaP256)
            Assert.All(requests, r => Assert.Equal(subjectAlgorithm, r.KeyAlgorithm));
    }

    /// <summary>
    /// A certificate revoked for key compromise is not reissued over the key it had. The
    /// comparison reads a composite key from the certificate and from the request, and tells the
    /// same key from another of the same algorithm.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task A_composite_key_revoked_for_compromise_is_not_reissued(string algorithm)
    {
        var world = await WorldAsync(algorithm);
        var keys = CompositeLane.Keys(algorithm);
        var (_, row) = await LeafAsync(world, world.Issuing, "device-11.example.test", keys);

        Assert.True(CertificateIssuanceService.ReusesCompromisedKey(row, CompositeLane.Csr(keys, "device-11.example.test"), out var sameKeyError));
        Assert.Null(sameKeyError);
        Assert.False(CertificateIssuanceService.ReusesCompromisedKey(row, CompositeLane.Csr(CompositeLane.Keys(algorithm), "device-11.example.test"), out var otherKeyError));
        Assert.Null(otherKeyError);

        var tracked = world.W.Db.Certificates.Single(c => c.CertificateId == row.CertificateId);
        tracked.Revoked = true;
        tracked.RevocationReason = nameof(RevocationReason.KeyCompromise);
        tracked.RevocationDate = DateTime.UtcNow;
        world.W.Db.SaveChanges();

        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => world.W.Issuance.ReissueCertificateAsync(row.CertificateId, null, null, null, DateTime.UtcNow.AddDays(60)));
        Assert.Contains("key compromise", refused.Message, StringComparison.Ordinal);
        using var db = world.W.World.OpenDb();
        Assert.False(db.Certificates.Single(c => c.CertificateId == row.CertificateId).IsReissued);
    }

    /// <summary>
    /// A composite CA's OCSP responder and timestamp signer are reissued: each gets a new ML-DSA
    /// key of the composite's level and a certificate the composite CA key signs.
    /// </summary>
    [Fact]
    public async Task The_responder_and_the_timestamp_signer_of_a_composite_ca_are_reissued()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = await WorldAsync(algorithm);
        var before = world.Reload(world.Issuing);

        await world.W.Creation.ReissueInfrastructureCertsAsync(world.Issuing.Id, reissueOcsp: true, reissueTsa: true);

        var after = world.Reload(world.Issuing);
        Assert.NotEqual(before.OcspResponderCertificateId, after.OcspResponderCertificateId);
        Assert.NotEqual(before.TsaCertificateId, after.TsaCertificateId);
        foreach (var id in new[] { after.OcspResponderCertificateId, after.TsaCertificateId })
        {
            var certificate = Stored(world, id);
            Assert.Equal("ML-DSA-65", Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(certificate)).Parameters.Name, ignoreCase: true);
            CompositeLane.AssertSignedWith(algorithm, certificate);
            SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(world.IssuingCertificate));
        }
        Assert.Null(OcspResponderRules.IssuerProblem(Stored(world, after.OcspResponderCertificateId), world.IssuingCertificate));
    }

    // ── Revocation and the issuer checks ────────────────────────────────────────────────────

    /// <summary>
    /// Revoking a certificate a composite CA issued, end to end: the row is revoked, the fact
    /// the save queues for the signer names the CA by the hash of its composite key, the signer
    /// takes it into its journal, the responder answers revoked, a CRL of the CA lists it, and
    /// the journal verifies. Revoking the composite CA itself names its parent's composite key.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task Revoking_a_certificate_of_a_composite_ca_works_end_to_end(string algorithm)
    {
        using var sandbox = new JournalSandbox();
        X509Certificate issuing, root, leaf;
        await using (var journal = JournalOver(sandbox))
        {
            var world = await WorldAsync(algorithm, journal);
            issuing = world.IssuingCertificate;
            root = world.RootCertificate;
            CertificateEntity leafRow;
            (leaf, leafRow) = await LeafAsync(world, world.Issuing, "compromised.example.test");
            var (bystander, bystanderRow) = await LeafAsync(world, world.Issuing, "bystander.example.test");
            var factsBefore = world.W.Db.SignerFacts.AsNoTracking().Count();

            var result = await Revocation(world).RevokeCertificateAsync(leafRow.CertificateId, null, RevocationReason.KeyCompromise);

            Assert.Equal(leafRow.SerialNumber, result.SerialNumber);
            using (var db = world.W.World.OpenDb())
            {
                var row = db.Certificates.Single(c => c.CertificateId == leafRow.CertificateId);
                Assert.True(row.Revoked);
                Assert.Equal(nameof(RevocationReason.KeyCompromise), row.RevocationReason);
                Assert.False(db.Certificates.Single(c => c.CertificateId == bystanderRow.CertificateId).Revoked);

                // The fact for the journal names the certificate by its serial and its issuer's composite key.
                var fact = Assert.Single(db.SignerFacts.OrderBy(f => f.Id).Skip(factsBefore).ToList());
                Assert.Equal(RecordType.Revocation, fact.Type);
                var payload = RevocationPayload.Decode(fact.Payload);
                Assert.Equal(leaf.SerialNumber, new BigInteger(1, payload.Serial));
                Assert.Equal(KeyHash(issuing), payload.CaKey);
                Assert.Equal(world.Issuing.Id.ToString("D"), payload.Ca);
                Assert.Equal((ulong)RevocationReason.KeyCompromise, payload.Reason);

                // The signer takes it.
                Assert.Equal(1, await SignerFactDrain.DrainOnceAsync(db, world.W.Signer, NullLogger.Instance));
            }

            // OCSP: revoked for the one, good for the other, signed by the delegated responder.
            Assert.IsType<RevokedStatus>(await OcspStatusAsync(world, issuing, leaf.SerialNumber));
            Assert.Null(await OcspStatusAsync(world, issuing, bystander.SerialNumber));

            // A CRL of the CA lists it; one that leaves it out is refused, because the journal holds the revocation.
            var crl = CompositeCrlTests.Sign(world.W.Signer, world.Issuing, issuing, number: 1, baseNumber: null, leaf.SerialNumber);
            SignatureVerification.VerifyCrl(crl, KeyCodec.PublicKeyOf(issuing));
            Assert.NotNull(crl.GetRevokedCertificate(leaf.SerialNumber));
            Assert.Throws<SigningRefusedException>(() => CompositeCrlTests.Sign(world.W.Signer, world.Issuing, issuing, number: 2, baseNumber: null));

            // The composite CA itself: its certificate is revoked, and the fact names the root's composite key.
            world.W.Db.ChangeTracker.Clear();
            await Revocation(world).RevokeCertificateAsync(world.Issuing.CertificateId, null, RevocationReason.CACompromise);
            using (var db = world.W.World.OpenDb())
            {
                Assert.True(db.Certificates.Single(c => c.CertificateId == world.Issuing.CertificateId).Revoked);
                var caFact = RevocationPayload.Decode(db.SignerFacts.Where(f => f.Type == RecordType.Revocation).OrderBy(f => f.Id).Last().Payload);
                Assert.Equal(issuing.SerialNumber, new BigInteger(1, caFact.Serial));
                Assert.Equal(KeyHash(root), caFact.CaKey);
                Assert.True(await SignerFactDrain.DrainOnceAsync(db, world.W.Signer, NullLogger.Instance) >= 1);
            }
        }

        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        var revocations = sandbox.Records().Where(r => r.Record.Type == RecordType.Revocation).ToList();
        Assert.All(revocations, r => Assert.True(r.Record.NodeAsserted));
        var journaled = revocations.Select(r => RevocationPayload.Decode(r.Record.Payload)).ToList();
        Assert.Contains(journaled, p => new BigInteger(1, p.Serial).Equals(leaf.SerialNumber) && p.CaKey.AsSpan().SequenceEqual(KeyHash(issuing)));
        Assert.Contains(journaled, p => new BigInteger(1, p.Serial).Equals(issuing.SerialNumber) && p.CaKey.AsSpan().SequenceEqual(KeyHash(root)));
        var crlRecord = CrlPayload.Decode(Assert.Single(sandbox.Records(), r => r.Record.Type == RecordType.Crl).Record.Payload);
        Assert.Equal(KeyHash(issuing), crlRecord.CaKey);
    }

    /// <summary>
    /// A row with no issuer link, as rows written before the links existed. The back-fill links
    /// it to the composite CA whose key verifies its signature, and a composite root to itself.
    /// Under a composite CA that has two certificates with one name (it was renewed), revocation
    /// finds the issuer by checking the certificate's composite signature under each candidate's key.
    /// </summary>
    [Fact]
    public async Task A_row_with_no_issuer_link_is_matched_to_its_composite_issuer_by_signature()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = await WorldAsync(algorithm);
        var issuing = world.IssuingCertificate;
        var (first, firstRow) = await LeafAsync(world, world.Issuing, "legacy-one.example.test");
        var (_, secondRow) = await LeafAsync(world, world.Issuing, "legacy-two.example.test");

        void Unlink(params Guid?[] ids)
        {
            world.W.Db.ChangeTracker.Clear();
            foreach (var id in ids)
            {
                var row = world.W.Db.Certificates.Single(c => c.CertificateId == id);
                row.IssuerCertificateId = null;
                row.SigningProfileId = null;
            }
            world.W.Db.SaveChanges();
            world.W.Db.ChangeTracker.Clear();
        }

        // The back-fill: a leaf, the issuing CA and the root lose their links and get them back.
        Unlink(secondRow.CertificateId, world.Issuing.CertificateId, world.Root.CertificateId);
        using (var db = world.W.World.OpenDb())
        {
            var result = await IssuerCertificateBackfill.RunAsync(db);
            // The world's other rows have no links either; every row scanned is linked.
            Assert.True(result.Linked >= 3, $"linked {result.Linked}");
            Assert.Equal((result.Scanned, 0, 0), (result.Linked, result.Ambiguous, result.Unmatched));
        }
        using (var db = world.W.World.OpenDb())
        {
            Assert.Equal(world.Issuing.CertificateId, db.Certificates.Single(c => c.CertificateId == secondRow.CertificateId).IssuerCertificateId);
            Assert.Equal(world.Root.CertificateId, db.Certificates.Single(c => c.CertificateId == world.Issuing.CertificateId).IssuerCertificateId);
            Assert.Equal(world.Root.CertificateId, db.Certificates.Single(c => c.CertificateId == world.Root.CertificateId).IssuerCertificateId);
        }

        // Revocation, after a renewal: the fact names the composite key, so the issuer was found among the two.
        await RenewAsync(world, world.Issuing, years: 8);
        Unlink(firstRow.CertificateId);
        await Revocation(world).RevokeCertificateAsync(firstRow.CertificateId, null, RevocationReason.Superseded);
        using (var db = world.W.World.OpenDb())
        {
            Assert.True(db.Certificates.Single(c => c.CertificateId == firstRow.CertificateId).Revoked);
            var fact = RevocationPayload.Decode(db.SignerFacts.Where(f => f.Type == RecordType.Revocation).OrderBy(f => f.Id).Last().Payload);
            Assert.Equal(first.SerialNumber, new BigInteger(1, fact.Serial));
            Assert.Equal(KeyHash(issuing), fact.CaKey);
            Assert.Equal(world.Issuing.Id.ToString("D"), fact.Ca);
        }
    }

    /// <summary>
    /// A certificate the database does not hold is adopted only when it verifies under the
    /// composite CA's key: one the CA issued is adopted and revoked, and one that another
    /// composite key signed under the CA's name is refused.
    /// </summary>
    [Fact]
    public async Task A_certificate_is_adopted_only_when_the_composite_ca_signed_it()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var world = await WorldAsync(algorithm);
        var issuing = world.IssuingCertificate;
        var (lost, lostRow) = await LeafAsync(world, world.Issuing, "lost-row.example.test");
        world.W.Db.ChangeTracker.Clear();
        world.W.Db.CertificateRequests.RemoveRange(world.W.Db.CertificateRequests.Where(r => r.IssuedCertificateId == lostRow.CertificateId));
        world.W.Db.Certificates.Remove(world.W.Db.Certificates.Single(c => c.CertificateId == lostRow.CertificateId));
        world.W.Db.SaveChanges();
        world.W.Db.ChangeTracker.Clear();
        var service = new RevokedSerialService(world.W.Db, InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), NullLogger<RevokedSerialService>.Instance);

        var adopted = await service.AdoptCertificateAsync(world.Issuing.Id, CertificateUtil.ConvertDerToPem(lost.GetEncoded(), "CERTIFICATE"),
            "Found on the device it was issued to.", RevocationReason.KeyCompromise, null, "tester");

        Assert.True(adopted.Revoked);
        Assert.Equal(CertificateUtil.FormatSerialNumber(lost.SerialNumber), adopted.Certificate.SerialNumber);
        Assert.Equal(world.Issuing.CertificateId, adopted.Certificate.IssuerCertificateId);

        // Signed under the CA's name by a composite key that is not the CA's.
        var impostor = TestCaMaterial.CreateCa(issuing.SubjectDN.ToString(), CompositeLane.Keys(algorithm));
        var forged = impostor.Issue(BigInteger.ValueOf(0x7001), "CN=forged.example.test", CompositeLane.Keys(CompositeLane.EcdsaP256).Public);
        Assert.Equal(issuing.SubjectDN.GetEncoded(), forged.IssuerDN.GetEncoded());
        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => service.AdoptCertificateAsync(world.Issuing.Id,
            CertificateUtil.ConvertDerToPem(forged.GetEncoded(), "CERTIFICATE"), "Found elsewhere.", null, null, "tester"));
        Assert.Contains("not signed by the key of this CA's current certificate", refused.Message, StringComparison.Ordinal);

        // A serial with no certificate at all is recorded as revoked under the composite CA.
        var tombstone = await service.RecordTombstoneAsync(world.Issuing.Id, "7002", RevocationReason.Superseded, null, "Reported lost.", null, "tester");
        Assert.Equal(world.Issuing.CertificateId, tombstone.Tombstone.CaCertificateId);
    }
}
