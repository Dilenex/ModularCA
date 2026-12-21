using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The re-key of a root CA (<c>docs/plans/ca-rekey-design.md</c>, slice 3) over the product's own
/// services and the in-process signer with a journal: the new self-signed certificate, the link
/// certificates (RFC 4210 4.4), activation, re-certification of a subordinate, abandonment,
/// withdrawal of a link, the served chain and rollover set, the signer's refusals, and PQC Only.
/// </summary>
public sealed class CaRootRekeyTests
{
    private static string KeyId(X509Certificate certificate)
        => Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded()));

    private static byte[] Ski(X509Certificate certificate)
        => SubjectKeyIdentifier.GetInstance(certificate.CertificateStructure.TbsCertificate.Extensions.GetExtension(X509Extensions.SubjectKeyIdentifier).GetParsedValue()).GetKeyIdentifier();

    private static byte[]? Aki(X509Certificate certificate)
        => certificate.CertificateStructure.TbsCertificate.Extensions.GetExtension(X509Extensions.AuthorityKeyIdentifier) is { } aki
            ? AuthorityKeyIdentifier.GetInstance(aki.GetParsedValue()).KeyIdentifier?.GetOctets()
            : null;

    private static async Task<RekeyWorld> RootWorldAsync(string rootAlgorithm = "ECDSA", int rootSize = 256)
    {
        var world = await RekeyWorld.CreateAsync(rootAlgorithm: rootAlgorithm, rootSize: rootSize);
        world.SetBaseUrl(world.Root);
        return world;
    }

    private static List<CaCertificateEntity> History(RekeyWorld world, Guid caId)
    {
        using var db = world.W.World.OpenDb();
        return db.CaCertificates.AsNoTracking().Where(h => h.CertificateAuthorityId == caId).OrderBy(h => h.Id).ToList();
    }

    private static CertificateEntity Row(RekeyWorld world, Guid certificateId)
    {
        using var db = world.W.World.OpenDb();
        return db.Certificates.AsNoTracking().Single(c => c.CertificateId == certificateId);
    }

    /// <summary>
    /// Staged, a root has four certificates: its current one (OldWithOld), the new key's
    /// self-signed one (NewWithNew), and the two links. Each link names the root as subject and
    /// issuer, carries the subject key's identifier and the signing key's, verifies under the
    /// signing key, and ends within the current certificate at the plan's link end. The history
    /// records each over its subject key naming its signing key, and a second stage resumes
    /// without signing again. The root still issues with its earlier key.
    /// </summary>
    [Fact]
    public async Task A_staged_root_has_its_new_certificate_and_both_links()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var oldHead = root.CertificateId!.Value;
        var old = world.Certificate(oldHead);

        var plan = await world.Rekey().PlanAsync(root.Id, "ECDSA", 384, 10, DateTime.UtcNow);
        Assert.True(plan.IsRoot);
        Assert.True(plan.IssueNewWithOld && plan.IssueOldWithNew);
        Assert.NotNull(plan.LinkNotAfter);
        Assert.Contains(plan.Advisories, a => a.Reason == CaRekeyService.RecertifyChildrenAdvisory);
        var staged = await world.Rekey().StageAsync(root.Id, plan.ToParameters(false, null), null, "tester");

        var generation = Assert.Single(world.Generations(root.Id), g => g.Generation == 2);
        Assert.Equal(CaKeyGenerationEntity.StateStaged, generation.State);
        var newWithNew = staged.Certificate;
        Assert.Equal(old.SubjectDN.ToString(), newWithNew.SubjectDN.ToString());
        Assert.Equal(old.SubjectDN.ToString(), newWithNew.IssuerDN.ToString());
        SignatureVerification.VerifyCertificate(newWithNew, KeyCodec.PublicKeyOf(newWithNew));
        Assert.Equal(staged.Head.CertificateId, Row(world, staged.Head.CertificateId).IssuerCertificateId);
        Assert.Equal(oldHead, world.Ca(root.Id).CertificateId);

        Assert.NotNull(staged.Links);
        Assert.Equal(2, staged.Links!.Count);
        var nwo = new X509Certificate(Assert.Single(staged.Links, l => l.Kind == CaCertificateEntity.KindLinkNewWithOld).Row.RawCertificate);
        var own = new X509Certificate(Assert.Single(staged.Links, l => l.Kind == CaCertificateEntity.KindLinkOldWithNew).Row.RawCertificate);
        foreach (var (link, subject, signer) in new[] { (nwo, newWithNew, old), (own, old, newWithNew) })
        {
            Assert.Equal(old.SubjectDN.ToString(), link.SubjectDN.ToString());
            Assert.Equal(old.SubjectDN.ToString(), link.IssuerDN.ToString());
            Assert.Equal(KeyId(subject), KeyId(link));
            SignatureVerification.VerifyCertificate(link, KeyCodec.PublicKeyOf(signer));
            Assert.Equal(Ski(subject), Ski(link));
            Assert.Equal(Ski(signer), Aki(link));
            Assert.True(link.NotBefore >= old.NotBefore && link.NotAfter <= old.NotAfter);
            Assert.True(link.NotAfter <= DateTime.UtcNow.AddYears(1).AddMinutes(1));
            Assert.True(link.GetBasicConstraints() >= 0);
        }

        var history = History(world, root.Id);
        Assert.Contains(history, h => h.Kind == CaCertificateEntity.KindLinkNewWithOld && h.KeyId == KeyId(newWithNew) && h.SignerKeyId == KeyId(old));
        Assert.Contains(history, h => h.Kind == CaCertificateEntity.KindLinkOldWithNew && h.KeyId == KeyId(old) && h.SignerKeyId == KeyId(newWithNew));
        Assert.Contains(history, h => h.CertificateId == staged.Head.CertificateId && h.Kind == CaCertificateEntity.KindPrimary && h.SignerKeyId == KeyId(newWithNew));

        // The rollover set: OldWithOld, NewWithNew and both links.
        using (var db = world.W.World.OpenDb())
            Assert.Equal(4, (await CaKeyRing.RolloverSetAsync(db, root.Id, DateTime.UtcNow)).Count);

        var again = await world.Rekey().StageAsync(root.Id, plan.ToParameters(false, null), null, "tester");
        Assert.True(again.Resumed);
        Assert.Equal(staged.Links.Select(l => l.Row.CertificateId).OrderBy(x => x), again.Links!.Select(l => l.Row.CertificateId).OrderBy(x => x));

        // The staged key signs no leaf, and the earlier key still does.
        await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(root, staged.Head.CertificateId));
        Assert.NotEmpty(await world.SignLeafAsync(root, oldHead));
    }

    /// <summary>
    /// Activated, the root signs with its new key, the earlier one is revocation-only, and the
    /// subordinate keeps its certificate (signed by the earlier key) until it is re-certified;
    /// its served chain is then its new certificate, NewWithNew and the NewWithOld bridge. A
    /// second re-certification is refused: nothing is left to do.
    /// </summary>
    [Fact]
    public async Task An_activated_root_recertifies_its_subordinate_and_the_chain_carries_the_bridge()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var issuing = world.Issuing;
        var oldHead = root.CertificateId!.Value;
        var issuingBefore = world.Certificate(issuing.CertificateId);
        var staged = await world.StageAsync(root, "ECDSA", 384, 10);
        var activated = await world.Rekey().ActivateAsync(root.Id, "tester");

        Assert.Equal(staged.Head.CertificateId, world.Ca(root.Id).CertificateId);
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, world.Generations(root.Id).Single(g => g.Generation == 1).State);
        Assert.Contains(oldHead, world.Crls.Generated);

        // Not yet re-certified: the subordinate chains to the earlier root, with no bridge.
        Assert.Contains((await world.Renewal().ChildrenToRecertifyAsync(root.Id)), c => c.Id == issuing.Id);
        var issuingHead = issuing.CertificateId!.Value;
        using (var db = world.W.World.OpenDb())
            Assert.Equal(new[] { issuingHead, oldHead }, (await IssuerChainResolver.ServedChainAsync(db, issuingHead)).Select(c => c.CertificateId));
        var (leaf, leafCertificate) = await world.LeafAsync(issuing, "before-recertify");
        SignatureVerification.VerifyCertificate(leafCertificate, KeyCodec.PublicKeyOf(issuingBefore));

        var plan = await world.Renewal().PlanRecertificationAsync(issuing.Id, DateTime.UtcNow);
        Assert.Equal(issuingBefore.NotAfter.ToUniversalTime(), plan.NotAfter, TimeSpan.FromSeconds(1));
        var recertified = await world.Renewal().RecertifyAsync(issuing.Id, null, null, "tester");
        var issuingAfter = world.Certificate(recertified.Renewed.CertificateId);
        SignatureVerification.VerifyCertificate(issuingAfter, KeyCodec.PublicKeyOf(staged.Certificate));
        Assert.Equal(KeyId(issuingBefore), KeyId(issuingAfter));
        Assert.Equal(Ski(staged.Certificate), Aki(issuingAfter));
        Assert.True(issuingAfter.NotAfter <= issuingBefore.NotAfter);
        var history = History(world, issuing.Id).Single(h => h.CertificateId == recertified.Renewed.CertificateId);
        Assert.Equal(CaCertificateEntity.OriginRecertification, history.Origin);
        Assert.Equal(KeyId(staged.Certificate), history.SignerKeyId);
        Assert.Equal(recertified.Renewed.CertificateId, world.Ca(issuing.Id).CertificateId);
        Assert.False(Row(world, issuing.CertificateId!.Value).Revoked);

        var nwo = History(world, root.Id).Single(h => h.Kind == CaCertificateEntity.KindLinkNewWithOld).CertificateId;
        using (var db = world.W.World.OpenDb())
            Assert.Equal(new[] { recertified.Renewed.CertificateId, staged.Head.CertificateId, nwo },
                (await IssuerChainResolver.ServedChainAsync(db, recertified.Renewed.CertificateId)).Select(c => c.CertificateId));

        // With the switch off, the chain stops at NewWithNew.
        await world.Rekey().SetLinkInChainsAsync(root.Id, 2, false);
        using (var db = world.W.World.OpenDb())
            Assert.DoesNotContain(nwo, (await IssuerChainResolver.ServedChainAsync(db, recertified.Renewed.CertificateId)).Select(c => c.CertificateId));

        var again = await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Renewal().RecertifyAsync(issuing.Id, null, null, "tester"));
        Assert.Equal(ErrorCodes.CaRecertificationNotNeeded, again.Code);
        Assert.Empty(await world.Renewal().ChildrenToRecertifyAsync(root.Id));
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Renewal().RecertifyAsync(root.Id, null, null, "tester"));
        Assert.NotNull(leaf);
    }

    /// <summary>
    /// A signed CMP response of a subordinate re-certified under a re-keyed root carries, after
    /// the signer's certificate, the rest of the chain served for the CA: NewWithNew and the
    /// NewWithOld bridge, as EST <c>cacerts</c> and enrollment chains do. With the bridge switched
    /// off, it carries NewWithNew alone.
    /// </summary>
    [Fact]
    public async Task A_cmp_response_carries_the_served_chain_with_the_roots_bridge_in_extra_certs()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var staged = await world.StageAsync(root, "ECDSA", 384, 10);
        await world.Rekey().ActivateAsync(root.Id, "tester");
        var recertified = await world.Renewal().RecertifyAsync(world.Issuing.Id, null, null, "tester");
        var nwo = History(world, root.Id).Single(h => h.Kind == CaCertificateEntity.KindLinkNewWithOld).CertificateId;
        var issuing = world.Ca(world.Issuing.Id);
        using (var db = world.W.World.OpenDb())
        {
            var signing = db.SigningProfiles.First(p => p.IssuerId == issuing.CertificateId);
            var profile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "cmp-device", ValidityPeriodMax = "P30D" };
            db.CertProfiles.Add(profile);
            db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
            {
                Id = Guid.NewGuid(), CaId = issuing.Id, Protocol = "CMP", IsEnabled = true, SigningProfileId = signing.Id, CertProfileId = profile.Id,
            });
            db.SaveChanges();
        }

        async Task<List<byte[]>> ExtraCertsAsync()
        {
            using var db = world.W.World.OpenDb();
            var cmp = new ModularCA.Core.Services.Cmp.CmpService(db,
                ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.ICertificateRevocationService>.Create(), new CaResolverService(db),
                ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.IProtocolAuditService>.Create(),
                ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ModularCA.Core.Services.Enrollment.IEnrollmentPipeline>.Create(),
                ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ModularCA.Core.Services.IEnrollmentTokenService>.Create(),
                Microsoft.Extensions.Logging.Abstractions.NullLogger<ModularCA.Core.Services.Cmp.CmpService>.Instance, world.W.Signer);
            var header = new Org.BouncyCastle.Asn1.Cmp.PkiHeaderBuilder(Org.BouncyCastle.Asn1.Cmp.PkiHeader.CMP_2000,
                new GeneralName(new X509Name("CN=cmp-client")), new GeneralName(world.Certificate(issuing.CertificateId).SubjectDN));
            header.SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow));
            header.SetTransactionID(new DerOctetString(RandomNumberGenerator.GetBytes(16)));
            header.SetSenderNonce(new DerOctetString(RandomNumberGenerator.GetBytes(16)));
            var body = new Org.BouncyCastle.Asn1.Cmp.PkiBody(Org.BouncyCastle.Asn1.Cmp.PkiBody.TYPE_GEN_MSG,
                new Org.BouncyCastle.Asn1.Cmp.GenMsgContent(new Org.BouncyCastle.Asn1.Cmp.InfoTypeAndValue(new DerObjectIdentifier("1.3.6.1.5.5.7.4.17"))));
            var answer = Org.BouncyCastle.Asn1.Cmp.PkiMessage.GetInstance(Asn1Object.FromByteArray(
                await cmp.ProcessRequestAsync(new Org.BouncyCastle.Asn1.Cmp.PkiMessage(header.Build(), body).GetDerEncoded(), issuing.Label, "10.0.0.5")));
            Assert.NotNull(answer.Protection);
            return answer.GetExtraCerts().Select(c => c.X509v3PKCert.GetEncoded()).ToList();
        }

        var extra = await ExtraCertsAsync();
        Assert.Equal(new[] { recertified.Renewed.CertificateId, staged.Head.CertificateId, nwo }.Select(id => Row(world, id).RawCertificate),
            extra);

        await world.Rekey().SetLinkInChainsAsync(root.Id, 2, false);
        Assert.Equal(new[] { recertified.Renewed.CertificateId, staged.Head.CertificateId }.Select(id => Row(world, id).RawCertificate), await ExtraCertsAsync());
    }

    /// <summary>
    /// The signer's judgment of a link it is asked to sign outside the service: a third link of a
    /// kind on record, a link past the plan's end, a link under another subject, and a link over
    /// a key that is not the root's are refused. A NewWithOld that was withdrawn before activation
    /// stops the activation: the signer activates a root only with its bridge on record.
    /// </summary>
    [Fact]
    public async Task The_signer_refuses_links_it_was_not_asked_for_and_activation_without_the_bridge()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var oldHead = root.CertificateId!.Value;
        var old = world.Certificate(oldHead);
        var staged = await world.StageAsync(root, "ECDSA", 384, 10);
        var linkEnd = staged.Links!.Max(l => l.Row.NotAfter);

        X509V3CertificateGenerator Link(X509Certificate subject, X509Certificate signer, DateTime? notAfter = null, X509Name? name = null)
        {
            var generator = new X509V3CertificateGenerator();
            generator.SetSerialNumber(BigInteger.ValueOf(Random.Shared.NextInt64(1, long.MaxValue)));
            generator.SetIssuerDN(name ?? old.SubjectDN);
            generator.SetSubjectDN(name ?? old.SubjectDN);
            generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
            generator.SetNotAfter(notAfter ?? linkEnd.AddMinutes(-5));
            var spki = subject.CertificateStructure.SubjectPublicKeyInfo;
            generator.SetSubjectPublicKeyInfo(spki);
            foreach (var oid in old.CertificateStructure.TbsCertificate.Extensions.GetExtensionOids())
            {
                var was = old.CertificateStructure.TbsCertificate.Extensions.GetExtension(oid);
                if (oid.Equals(X509Extensions.SubjectKeyIdentifier))
                    generator.AddExtension(oid, was.IsCritical, X509ExtensionUtilities.CreateSubjectKeyIdentifier(spki));
                else if (!oid.Equals(X509Extensions.AuthorityKeyIdentifier))
                    generator.AddExtension(oid, was.IsCritical, Asn1Object.FromByteArray(was.Value.GetOctets()));
            }
            generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
                X509ExtensionUtilities.CreateAuthorityKeyIdentifier(signer.CertificateStructure.SubjectPublicKeyInfo));
            return generator;
        }
        X509Certificate Sign(X509V3CertificateGenerator generator, Guid key)
        {
            var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(world.Certificate(key)));
            var context = SigningContext.ForCa("rekey-test", SigningPurpose.CaRekey, root.Id, root.SpaceId);
            return generator.Generate(new SigningServiceSignatureFactory(world.W.Signer, new KeyRef(key), algorithm, context));
        }

        var once = Assert.Throws<SigningRefusedException>(() => Sign(Link(staged.Certificate, old), oldHead));
        Assert.Contains("once per staging", once.Message);
        Assert.Throws<SigningRefusedException>(() => Sign(Link(staged.Certificate, old, notAfter: linkEnd.AddDays(30)), oldHead));
        Assert.Throws<SigningRefusedException>(() => Sign(Link(staged.Certificate, old, name: new X509Name("CN=Someone Else")), oldHead));
        var stranger = world.Certificate(world.Issuing.CertificateId);
        Assert.Throws<SigningRefusedException>(() => Sign(Link(stranger, old), oldHead));

        // Withdraw the bridge before activation: the activation is refused and nothing changes.
        var nwo = staged.Links!.Single(l => l.Kind == CaCertificateEntity.KindLinkNewWithOld);
        var (withdrawn, _) = await world.Rekey().WithdrawLinkAsync(root.Id, nwo.Row.CertificateId, "tester");
        Assert.NotNull(withdrawn.History.WithdrawnAt);
        Assert.True(withdrawn.Row.Revoked);
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => world.Rekey().ActivateAsync(root.Id, "tester"));
        Assert.Equal(SigningRefusalReason.EvidenceRequired, refused.Reason);
        Assert.Equal(oldHead, world.Ca(root.Id).CertificateId);
        Assert.Equal(CaKeyGenerationEntity.StateStaged, world.Generations(root.Id).Single(g => g.Generation == 2).State);
    }

    /// <summary>
    /// An abandoned root re-key withdraws and revokes the new certificate and both links, so none
    /// is served again, and the earlier key's CRL (which lists NewWithOld) is generated.
    /// </summary>
    [Fact]
    public async Task An_abandoned_root_rekey_withdraws_its_certificate_and_links()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var oldHead = root.CertificateId!.Value;
        var staged = await world.StageAsync(root, "ECDSA", 384, 10);
        world.Crls.Generated.Clear();

        var aborted = await world.Rekey().AbortAsync(root.Id, "tester");
        Assert.Equal(CaKeyGenerationEntity.StateAbandoned, aborted.Generation.State);
        Assert.Contains(oldHead, world.Crls.Generated);
        foreach (var id in staged.Links!.Select(l => l.Row.CertificateId).Append(staged.Head.CertificateId))
        {
            Assert.True(Row(world, id).Revoked);
            Assert.NotNull(History(world, root.Id).Single(h => h.CertificateId == id).WithdrawnAt);
        }
        using var db = world.W.World.OpenDb();
        Assert.Empty(await CaKeyRing.RolloverSetAsync(db, root.Id, DateTime.UtcNow));
        Assert.Equal(oldHead, world.Ca(root.Id).CertificateId);
    }

    /// <summary>
    /// After activation one link is withdrawn on its own: it is revoked for cessation of
    /// operation, leaves the rollover set and the chain, the CRL of the key that signed it is
    /// generated, nothing else is revoked, and withdrawing it again is a conflict.
    /// </summary>
    [Fact]
    public async Task A_link_is_withdrawn_alone()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var staged = await world.StageAsync(root, "ECDSA", 384, 10);
        await world.Rekey().ActivateAsync(root.Id, "tester");
        var own = staged.Links!.Single(l => l.Kind == CaCertificateEntity.KindLinkOldWithNew);
        var nwo = staged.Links!.Single(l => l.Kind == CaCertificateEntity.KindLinkNewWithOld);
        world.Crls.Generated.Clear();

        var (link, incomplete) = await world.Rekey().WithdrawLinkAsync(root.Id, own.Row.CertificateId, "tester");
        Assert.Empty(incomplete);
        Assert.Equal(nameof(ModularCA.Shared.Enums.RevocationReason.CessationOfOperation), link.Row.RevocationReason);
        Assert.Equal(new[] { staged.Head.CertificateId }, world.Crls.Generated);
        Assert.False(Row(world, nwo.Row.CertificateId).Revoked);
        Assert.False(Row(world, staged.Head.CertificateId).Revoked);
        using (var db = world.W.World.OpenDb())
        {
            var set = (await CaKeyRing.RolloverSetAsync(db, root.Id, DateTime.UtcNow)).Select(c => c.CertificateId).ToList();
            Assert.DoesNotContain(own.Row.CertificateId, set);
            Assert.Contains(nwo.Row.CertificateId, set);
        }
        var twice = await Assert.ThrowsAsync<ResourceConflictException>(() => world.Rekey().WithdrawLinkAsync(root.Id, own.Row.CertificateId, "tester"));
        Assert.Equal(ErrorCodes.CaRekeyState, twice.Code);
        await Assert.ThrowsAsync<ResourceNotFoundException>(() => world.Rekey().WithdrawLinkAsync(root.Id, staged.Head.CertificateId, "tester"));
    }

    /// <summary>
    /// PQC Only (the stricter reading): a classical root moving to ML-DSA in a scope in the mode
    /// gets no link, since one would be signed by its classical key and the other would certify
    /// it; the plan says so in a warning, and activation needs no bridge. Under the mode the
    /// signer also refuses a link signed by the classical key. A root already post-quantum gets
    /// both links in the mode.
    /// </summary>
    [Fact]
    public async Task In_pqc_only_mode_a_classical_root_gets_no_links_and_a_post_quantum_one_gets_both()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var old = world.Certificate(root.CertificateId);
        using (var db = world.W.World.OpenDb())
        {
            db.Spaces.Single(s => s.Id == world.W.SpaceId).PqcOnlySince = DateTime.UtcNow.AddMinutes(-1);
            db.SaveChanges();
        }

        await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => world.Rekey().PlanAsync(root.Id, "ECDSA", 384, 10, DateTime.UtcNow));
        var plan = await world.Rekey().PlanAsync(root.Id, "ML-DSA-65", 0, 10, DateTime.UtcNow);
        Assert.False(plan.IssueNewWithOld || plan.IssueOldWithNew);
        Assert.Contains(plan.Advisories, a => a.Reason == CaRekeyService.NoLinksAdvisory && a.Severity == CaKeyAdvisory.Warning);
        var staged = await world.Rekey().StageAsync(root.Id, plan.ToParameters(false, [CaRekeyService.NoLinksAdvisory]), null, "tester");
        Assert.Empty(staged.Links!);
        Assert.True(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(staged.Certificate)));

        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(77));
        generator.SetIssuerDN(old.SubjectDN);
        generator.SetSubjectDN(old.SubjectDN);
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetSubjectPublicKeyInfo(staged.Certificate.CertificateStructure.SubjectPublicKeyInfo);
        generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(old.CertificateStructure.SubjectPublicKeyInfo));
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(old));
        Assert.Throws<SigningRefusedException>(() => generator.Generate(new SigningServiceSignatureFactory(world.W.Signer, new KeyRef(root.CertificateId!.Value), algorithm,
            SigningContext.ForCa("rekey-test", SigningPurpose.CaRekey, root.Id, root.SpaceId))));

        await world.Rekey().ActivateAsync(root.Id, "tester");
        Assert.Equal(staged.Head.CertificateId, world.Ca(root.Id).CertificateId);

        // Now post-quantum, the root's next re-key (to another post-quantum key) gets both links.
        world.SetBaseUrl(world.Ca(root.Id));
        var next = await world.Rekey().PlanAsync(root.Id, "ML-DSA-87", 0, 10, DateTime.UtcNow);
        Assert.True(next.IssueNewWithOld && next.IssueOldWithNew);
        var second = await world.Rekey().StageAsync(root.Id, next.ToParameters(false, null), null, "tester");
        Assert.Equal(2, second.Links!.Count);
    }

    /// <summary>The system signing CA is given no Composite ML-DSA key and no link certificates, and a root's link validity is 1 to 3 years.</summary>
    [Fact]
    public async Task A_composite_system_key_is_refused_and_the_link_validity_is_bounded()
    {
        await using var world = await RootWorldAsync();
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().PlanAsync(world.Root.Id, "ECDSA", 384, 10, DateTime.UtcNow, linkValidityYears: 4));
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().PlanAsync(world.Root.Id, "ECDSA", 384, 10, DateTime.UtcNow, linkValidityYears: 0));
        var three = await world.Rekey().PlanAsync(world.Root.Id, "ECDSA", 384, 10, DateTime.UtcNow, linkValidityYears: 3, issueOldWithNew: false);
        Assert.False(three.IssueOldWithNew);
        Assert.True(three.LinkNotAfter <= DateTime.UtcNow.AddYears(3).AddMinutes(1));

        using (var db = world.W.World.OpenDb())
        {
            // As bootstrap makes it: the label, and an instance root in no space.
            var system = db.CertificateAuthorities.Single(c => c.Id == world.Root.Id);
            system.Label = "system-signing-ca";
            system.SpaceId = null;
            db.SaveChanges();
        }
        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().PlanAsync(world.Root.Id, "MLDSA65-ECDSA-P384-SHA512", 0, 10, DateTime.UtcNow));
        Assert.Equal(ErrorCodes.CaRekeyNotBuiltForCa, refused.Code);
        var plain = await world.Rekey().PlanAsync(world.Root.Id, "ECDSA", 384, 10, DateTime.UtcNow);
        Assert.False(plain.IssueNewWithOld);
        Assert.Contains(plain.Advisories, a => a.Reason == CaRekeyService.SystemKeyMoveAdvisory);
    }

    /// <summary>
    /// A staged root whose link a stop left unsigned signs it on the next stage, but not while the
    /// root is out of service: the resume is refused and signs nothing until the root is enabled.
    /// </summary>
    [Fact]
    public async Task A_resumed_root_rekey_signs_no_missing_link_while_the_root_is_disabled()
    {
        await using var world = await RootWorldAsync();
        var root = world.Root;
        var plan = await world.Rekey().PlanAsync(root.Id, "ECDSA", 384, 10, DateTime.UtcNow);
        await world.Rekey().StageAsync(root.Id, plan.ToParameters(false, null), null, "tester");
        using (var db = world.W.World.OpenDb())
        {
            db.CaCertificates.Remove(db.CaCertificates.Single(h => h.CertificateAuthorityId == root.Id && h.Kind == CaCertificateEntity.KindLinkOldWithNew));
            db.CertificateAuthorities.Single(c => c.Id == root.Id).IsEnabled = false;
            db.SaveChanges();
        }
        var linksBefore = History(world, root.Id).Count(h => h.Kind == CaCertificateEntity.KindLinkOldWithNew);

        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().StageAsync(root.Id, plan.ToParameters(false, null), null, "tester"));

        Assert.Equal(ErrorCodes.IssuingCaDisabled, refused.Code);
        Assert.Contains("link certificates are signed", refused.Message);
        Assert.Equal(linksBefore, History(world, root.Id).Count(h => h.Kind == CaCertificateEntity.KindLinkOldWithNew));

        using (var db = world.W.World.OpenDb())
        {
            db.CertificateAuthorities.Single(c => c.Id == root.Id).IsEnabled = true;
            db.SaveChanges();
        }
        var resumed = await world.Rekey().StageAsync(root.Id, plan.ToParameters(false, null), null, "tester");
        Assert.True(resumed.Resumed);
        Assert.Contains(resumed.Links!, l => l.Kind == CaCertificateEntity.KindLinkOldWithNew);
    }
}
