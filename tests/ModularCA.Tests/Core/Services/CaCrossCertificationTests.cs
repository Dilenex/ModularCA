using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Modes;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Cross-certification between two roots of the instance (<c>docs/plans/ca-rekey-design.md</c>,
/// section 8, slice 6) over the product's services and the in-process signer with a journal: the
/// plan and its refusals, the certificates in both directions, path building from either anchor
/// (the managed validator and, for classical keys, the platform engine), what is served (EST
/// <c>cacerts</c>, the served chain and its one bridge), withdrawal and revocation of one
/// cross-certificate with the signing root's CRL listing it, the signer's own refusals, PQC Only,
/// and a stop completed under a ceremony.
/// </summary>
public sealed class CaCrossCertificationTests
{
    /// <summary>Root A ("Rekey Root" with "Rekey Issuing" below it) and root B ("Cross Root" with "Cross Issuing" below it), each with a public base URL.</summary>
    private sealed record Pair(RekeyWorld World, CertificateAuthorityEntity A, CertificateAuthorityEntity B, CertificateAuthorityEntity BIssuing) : IAsyncDisposable
    {
        public CaCrossCertificationService Cross(ISigningService? signer = null, ICrlService? crls = null, ModularCA.Shared.Modes.IInstanceModeGate? gate = null)
            => World.Cross(signer, gate, crls);

        public X509Certificate Certificate(CertificateAuthorityEntity ca) => World.Certificate(World.Ca(ca.Id).CertificateId);

        public ValueTask DisposeAsync() => World.DisposeAsync();
    }

    private static async Task<Pair> PairAsync(string bAlgorithm = "ECDSA", int bSize = 384, bool bInSpaceB = false, string aAlgorithm = "ECDSA", int aSize = 256)
    {
        var world = await RekeyWorld.CreateAsync(rootAlgorithm: aAlgorithm, rootSize: aSize);
        world.SetBaseUrl(world.Root);
        var w = world.W;
        var space = bInSpaceB ? w.World.SpaceB : w.SpaceId;
        var b = await w.Creation.CreateRootAsync("Cross Root", "Example", null, null, null, "US", bAlgorithm, bSize, 10, null, space);
        w.Db.ChangeTracker.Clear();
        var bIssuing = await w.Creation.CreateIntermediateAsync(b, w.Db.Certificates.Single(c => c.CertificateId == b.CertificateId),
            "Cross Issuing", "Example", null, null, null, "US", "ECDSA", 256, 5, null, space);
        w.Db.ChangeTracker.Clear();
        world.SetBaseUrl(b);
        world.SetBaseUrl(bIssuing);
        return new Pair(world, world.Ca(world.Root.Id), world.Ca(b.Id), world.Ca(bIssuing.Id));
    }

    /// <summary>Plans B certified by A (and the reverse) and issues it with no ceremony, every warning acknowledged.</summary>
    private static async Task<IReadOnlyList<CaCrossCertificate>> CrossAsync(Pair p, bool reverse = true)
    {
        var plan = await p.Cross().PlanAsync(p.B.Id, p.A.Id, reverse, 3, null, null, DateTime.UtcNow);
        return await p.Cross().IssueAsync(plan.ToParameters(plan.Advisories.Select(a => a.Reason)), null, "tester");
    }

    private static X509Certificate Parse(CaCrossCertificate cross) => new(cross.Row.RawCertificate);

    private static string KeyId(X509Certificate certificate)
        => Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded()));

    private static byte[]? Extension(X509Certificate certificate, DerObjectIdentifier oid)
        => certificate.CertificateStructure.TbsCertificate.Extensions?.GetExtension(oid)?.Value.GetOctets();

    private static byte[] Ski(X509Certificate certificate)
        => SubjectKeyIdentifier.GetInstance(Asn1Object.FromByteArray(Extension(certificate, X509Extensions.SubjectKeyIdentifier)!)).GetKeyIdentifier();

    private static byte[]? Aki(X509Certificate certificate)
        => Extension(certificate, X509Extensions.AuthorityKeyIdentifier) is { } aki ? AuthorityKeyIdentifier.GetInstance(Asn1Object.FromByteArray(aki)).KeyIdentifier?.GetOctets() : null;

    /// <summary>Whether a relying party that trusts <paramref name="anchor"/> alone, given <paramref name="pool"/>, accepts <paramref name="leaf"/> (the managed validator).</summary>
    private static bool Valid(X509Certificate leaf, X509Certificate anchor, params X509Certificate[] pool)
        => ManagedChainValidator.Validate(leaf, anchor, pool, DateTime.UtcNow).IsValid;

    /// <summary>The same question put to the operating system's chain engine (classical keys only).</summary>
    private static bool Engine(X509Certificate leaf, X509Certificate anchor, params X509Certificate[] pool)
    {
        using var l = X509CertificateLoader.LoadCertificate(leaf.GetEncoded());
        using var a = X509CertificateLoader.LoadCertificate(anchor.GetEncoded());
        var p = pool.Select(c => X509CertificateLoader.LoadCertificate(c.GetEncoded())).ToList();
        try
        {
            return X509ChainValidationUtil.ValidateWithPlatformEngine(l, a, anchorIssuers: null, requireRevocationCheck: false, out _, p);
        }
        finally
        {
            p.ForEach(c => c.Dispose());
        }
    }

    private static async Task<List<Guid>> ChainAsync(RekeyWorld world, Guid head)
    {
        using var db = world.W.World.OpenDb();
        return (await IssuerChainResolver.ServedChainAsync(db, head)).Select(c => c.CertificateId).ToList();
    }

    private static async Task<List<Guid>> ServedCrossesAsync(RekeyWorld world, Guid rootId)
    {
        using var db = world.W.World.OpenDb();
        return (await CaKeyRing.CrossCertificatesAsync(db, rootId, DateTime.UtcNow)).Select(c => c.Certificate.CertificateId).ToList();
    }

    /// <summary>The certificates of the EST <c>cacerts</c> answer of <paramref name="ca"/>, DER.</summary>
    private static async Task<List<byte[]>> EstBundleAsync(RekeyWorld world, CertificateAuthorityEntity ca)
    {
        using var db = world.W.World.OpenDb();
        var est = new EstService(db, world.W.World.Keystore, new CaResolverService(db), null!, null!,
            new StubSecurityPolicyService(new SecurityPolicyEntity()), null!, NullLogger<EstService>.Instance);
        return new CmsSignedData(await est.GetCaCertsAsync(world.Ca(ca.Id).Label)).GetCertificates().EnumerateMatches(null).Select(c => c.GetEncoded()).ToList();
    }

    private static void Change(RekeyWorld world, Action<ModularCA.Database.ModularCADbContext> change)
    {
        using var db = world.W.World.OpenDb();
        change(db);
        db.SaveChanges();
    }

    // ── Issue and path building ────────────────────────────────────────────────────────────

    /// <summary>
    /// Two classical roots certify each other. Each cross-certificate names the subject root's
    /// subject and key, the signing root as issuer, the signing key's identifier, a path length of
    /// the subject's hierarchy depth, and the signing root's CRL location; its history row is over
    /// the subject key naming the signing key and root. A client that trusts either root alone
    /// then accepts a leaf of the other, given the cross-certificate, under the managed validator
    /// and the platform engine alike, also with the other's self-signed root in the pool; without
    /// it, or with the cross-certificate of the other direction, it refuses. The product's own
    /// "issued by this CA" check is unchanged. A second issue is a conflict.
    /// </summary>
    [Fact]
    public async Task Two_roots_certify_each_other_and_a_client_trusting_either_accepts_the_others_leaves()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var aRoot = p.Certificate(p.A);
        var bRoot = p.Certificate(p.B);
        var aIssuing = w.Certificate(w.Issuing.CertificateId);
        var bIssuing = p.Certificate(p.BIssuing);
        var (_, aLeaf) = await w.LeafAsync(w.Issuing, "a-client");
        var (_, bLeaf) = await w.LeafAsync(p.BIssuing, "b-client");
        var (_, aDirect) = await w.LeafAsync(p.A, "a-direct");
        var (_, bDirect) = await w.LeafAsync(p.B, "b-direct");

        Assert.False(Valid(bLeaf, aRoot, bIssuing, bRoot));
        Assert.False(Valid(aLeaf, bRoot, aIssuing, aRoot));

        var plan = await p.Cross().PlanAsync(p.B.Id, p.A.Id, true, 3, null, null, DateTime.UtcNow);
        Assert.Equal(1, plan.SubjectPathLength);
        Assert.Equal(1, plan.IssuerPathLength);
        Assert.DoesNotContain(plan.Advisories, a => a.Severity == CaKeyAdvisory.Warning);
        Assert.Contains(plan.Advisories, a => a.Reason == CaCrossCertificationService.InChainsAdvisory && a.Severity == CaKeyAdvisory.Notice);
        Assert.True(plan.NotAfter <= DateTime.UtcNow.AddYears(3) && plan.NotAfter <= aRoot.NotAfter.ToUniversalTime());
        var issued = await p.Cross().IssueAsync(plan.ToParameters(null), null, "tester");

        Assert.Equal(2, issued.Count);
        var bByA = Parse(issued[0]);
        var aByB = Parse(issued[1]);
        Assert.NotEqual(Extension(bByA, X509Extensions.CrlDistributionPoints), Extension(aByB, X509Extensions.CrlDistributionPoints));
        foreach (var (cross, subject, signer, subjectCa, signerCa) in new[] { (issued[0], bRoot, aRoot, p.B, p.A), (issued[1], aRoot, bRoot, p.A, p.B) })
        {
            var certificate = Parse(cross);
            Assert.Equal(subject.SubjectDN.GetEncoded(), certificate.SubjectDN.GetEncoded());
            Assert.Equal(signer.SubjectDN.GetEncoded(), certificate.IssuerDN.GetEncoded());
            Assert.Equal(KeyId(subject), KeyId(certificate));
            SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(signer));
            Assert.Equal(Ski(subject), Ski(certificate));
            Assert.Equal(Ski(signer), Aki(certificate));
            Assert.Equal(1, certificate.GetBasicConstraints());
            Assert.Equal(Extension(subject, X509Extensions.KeyUsage), Extension(certificate, X509Extensions.KeyUsage));
            // The CRL location is the signing root's: the subject root's own would name the wrong CRL.
            var cdp = CrlDistPoint.GetInstance(Asn1Object.FromByteArray(Extension(certificate, X509Extensions.CrlDistributionPoints)!)).ToString();
            Assert.Contains(RekeyWorld.BaseUrl, cdp);
            Assert.NotEqual(Extension(subject, X509Extensions.CrlDistributionPoints), Extension(certificate, X509Extensions.CrlDistributionPoints));
            Assert.True(certificate.NotAfter <= subject.NotAfter && certificate.NotAfter <= signer.NotAfter);
            Assert.Equal(plan.NotAfter, certificate.NotAfter.ToUniversalTime());

            Assert.Equal(CaCertificateEntity.KindCross, cross.History.Kind);
            Assert.Equal(CaCertificateEntity.OriginCrossCertification, cross.History.Origin);
            Assert.Equal(subjectCa.Id, cross.History.CertificateAuthorityId);
            Assert.Equal(signerCa.Id, cross.History.IssuerCertificateAuthorityId);
            Assert.Equal((KeyId(subject), KeyId(signer)), (cross.History.KeyId, cross.History.SignerKeyId));
            Assert.False(cross.History.InChains);
            Assert.True(cross.Row.IsCA);
            Assert.Equal(signerCa.CertificateId, cross.Row.IssuerCertificateId);
            Assert.NotNull(cross.Row.ExpiryWarningDismissedAt);
        }
        // Each root's current certificate is unchanged.
        Assert.Equal(p.A.CertificateId, w.Ca(p.A.Id).CertificateId);
        Assert.Equal(p.B.CertificateId, w.Ca(p.B.Id).CertificateId);

        foreach (var check in new Func<X509Certificate, X509Certificate, X509Certificate[], bool>[] { Valid, Engine })
        {
            Assert.True(check(bLeaf, aRoot, [bIssuing, bByA]));
            Assert.True(check(aLeaf, bRoot, [aIssuing, aByB]));
            Assert.True(check(bDirect, aRoot, [bByA]));
            Assert.True(check(aDirect, bRoot, [aByB]));
            Assert.True(check(bLeaf, bRoot, [bIssuing, bByA]));
            Assert.True(check(aLeaf, aRoot, [aIssuing, aByB]));
            Assert.False(check(bLeaf, aRoot, [bIssuing, aByB]));
            Assert.False(check(aLeaf, bRoot, [aIssuing, bByA]));
        }
        // With the other root's self-signed certificate in the pool too, the path still builds.
        Assert.True(Valid(bLeaf, aRoot, bIssuing, bRoot, bByA));
        Assert.True(Valid(aLeaf, bRoot, aIssuing, aRoot, aByB));

        using (var net = X509CertificateLoader.LoadCertificate(bLeaf.GetEncoded()))
        using (var anchor = X509CertificateLoader.LoadCertificate(aRoot.GetEncoded()))
            Assert.False(X509ChainValidationUtil.ValidateAgainstAnchor(net, anchor, requireRevocationCheck: false, out _));

        var again = await Assert.ThrowsAsync<ResourceConflictException>(() => p.Cross().IssueAsync(plan.ToParameters(null), null, "tester"));
        Assert.Equal(ErrorCodes.CaCrossCertificateState, again.Code);
        Assert.Equal(ErrorCodes.CaCrossCertificateState,
            (await Assert.ThrowsAsync<ResourceConflictException>(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, DateTime.UtcNow))).Code);

        // The journal holds both, under the new purpose, each under the signing root's key.
        var records = w.Sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate).Select(r => CertificatePayload.Decode(r.Record.Payload))
            .Where(c => c.Context?.Purpose == nameof(SigningPurpose.CaCrossCertification)).ToList();
        Assert.Equal(2, records.Count);
        Assert.Contains(records, r => new BigInteger(1, r.Serial).Equals(bByA.SerialNumber) && r.IsCa);
        Assert.Contains(records, r => new BigInteger(1, r.Serial).Equals(aByB.SerialNumber) && r.IsCa);
    }

    /// <summary>
    /// A post-quantum root (ML-DSA-65) and a classical one cross-certify outside PQC Only: the plan
    /// warns that the classical key is joined to a post-quantum root, and each direction validates
    /// under the managed validator from either anchor.
    /// </summary>
    [Fact]
    public async Task A_post_quantum_root_and_a_classical_root_cross_certify_with_a_warning()
    {
        await using var p = await PairAsync("ML-DSA-65", 0);
        var w = p.World;
        var aRoot = p.Certificate(p.A);
        var bRoot = p.Certificate(p.B);
        var (_, aLeaf) = await w.LeafAsync(w.Issuing, "a-client");
        var (_, bLeaf) = await w.LeafAsync(p.BIssuing, "b-client");

        var plan = await p.Cross().PlanAsync(p.B.Id, p.A.Id, true, 3, null, null, DateTime.UtcNow);
        Assert.Contains(plan.Advisories, a => a.Reason == CaCrossCertificationService.MixedFamiliesAdvisory && a.Severity == CaKeyAdvisory.Warning);
        var issued = await p.Cross().IssueAsync(plan.ToParameters([CaCrossCertificationService.MixedFamiliesAdvisory]), null, "tester");
        var bByA = Parse(issued[0]);
        var aByB = Parse(issued[1]);

        Assert.True(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(bByA)));
        SignatureVerification.VerifyCertificate(bByA, KeyCodec.PublicKeyOf(aRoot));
        SignatureVerification.VerifyCertificate(aByB, KeyCodec.PublicKeyOf(bRoot));
        Assert.True(Valid(bLeaf, aRoot, p.Certificate(p.BIssuing), bByA));
        Assert.True(Valid(aLeaf, bRoot, w.Certificate(w.Issuing.CertificateId), aByB));
        Assert.False(Valid(bLeaf, aRoot, p.Certificate(p.BIssuing)));
        Assert.False(Valid(aLeaf, bRoot, w.Certificate(w.Issuing.CertificateId)));
    }

    // ── Served, withdrawn, revoked ─────────────────────────────────────────────────────────

    /// <summary>
    /// A cross-certificate is in the subject root's EST <c>cacerts</c> from issue, and in the
    /// chains served under it once turned on. Withdrawn on its own, it is revoked for cessation of
    /// operation, listed on the signing root's CRL (generated at once), and leaves the bundle and
    /// the chain, so a client given what is served no longer builds the path; the other direction
    /// is untouched until it is withdrawn too, from the root that signed it. A second withdrawal
    /// and turning a withdrawn one on are conflicts.
    /// </summary>
    [Fact]
    public async Task A_withdrawn_cross_certificate_is_served_nowhere_and_the_signing_roots_crl_lists_it()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var issued = await CrossAsync(p);
        var (bByA, aByB) = (issued[0], issued[1]);
        var aRoot = p.Certificate(p.A);
        var bRoot = p.Certificate(p.B);
        var (_, bLeaf) = await w.LeafAsync(p.BIssuing, "b-client");
        var (_, aLeaf) = await w.LeafAsync(w.Issuing, "a-client");
        var bIssuingHead = p.BIssuing.CertificateId!.Value;
        var aIssuingHead = w.Issuing.CertificateId!.Value;

        // Served: in cacerts at once, in chains once turned on.
        Assert.Contains(await EstBundleAsync(w, p.B), c => c.AsSpan().SequenceEqual(bByA.Row.RawCertificate));
        Assert.Contains(await EstBundleAsync(w, p.A), c => c.AsSpan().SequenceEqual(aByB.Row.RawCertificate));
        Assert.Equal(new[] { bIssuingHead, p.B.CertificateId!.Value }, await ChainAsync(w, bIssuingHead));
        await p.Cross().SetInChainsAsync(p.B.Id, bByA.Row.CertificateId, true);
        await p.Cross().SetInChainsAsync(p.A.Id, aByB.Row.CertificateId, true);
        Assert.Equal(new[] { bIssuingHead, p.B.CertificateId!.Value, bByA.Row.CertificateId }, await ChainAsync(w, bIssuingHead));
        Assert.Equal(new[] { aIssuingHead, p.A.CertificateId!.Value, aByB.Row.CertificateId }, await ChainAsync(w, aIssuingHead));
        X509Certificate[] Served(List<Guid> chain) => chain.Skip(1).Select(id => w.Certificate(id)).ToArray();
        Assert.True(Valid(bLeaf, aRoot, Served(await ChainAsync(w, bIssuingHead)).Prepend(p.Certificate(p.BIssuing)).ToArray()));
        Assert.True(Valid(aLeaf, bRoot, Served(await ChainAsync(w, aIssuingHead)).Prepend(w.Certificate(aIssuingHead)).ToArray()));

        w.Crls.Generated.Clear();
        var (withdrawn, incomplete) = await p.Cross(crls: w.SignedCrls()).WithdrawAsync(p.B.Id, bByA.Row.CertificateId, "tester");

        Assert.Empty(incomplete);
        Assert.True(withdrawn.Row.Revoked);
        Assert.Equal(nameof(ModularCA.Shared.Enums.RevocationReason.CessationOfOperation), withdrawn.Row.RevocationReason);
        Assert.NotNull(withdrawn.History.WithdrawnAt);
        Assert.False(withdrawn.History.InChains);
        var aCrl = new X509CrlParser().ReadCrl(w.StoredCrls[p.A.CertificateId!.Value].Der);
        aCrl.Verify(KeyCodec.PublicKeyOf(aRoot));
        Assert.NotNull(aCrl.GetRevokedCertificate(Parse(bByA).SerialNumber));
        Assert.Null(aCrl.GetRevokedCertificate(Parse(aByB).SerialNumber));

        Assert.DoesNotContain(await EstBundleAsync(w, p.B), c => c.AsSpan().SequenceEqual(bByA.Row.RawCertificate));
        Assert.Empty(await ServedCrossesAsync(w, p.B.Id));
        Assert.Equal(new[] { bIssuingHead, p.B.CertificateId!.Value }, await ChainAsync(w, bIssuingHead));
        Assert.False(Valid(bLeaf, aRoot, Served(await ChainAsync(w, bIssuingHead)).Prepend(p.Certificate(p.BIssuing)).ToArray()));
        // The other direction is untouched.
        Assert.Contains(aByB.Row.CertificateId, await ChainAsync(w, aIssuingHead));
        Assert.Contains(await EstBundleAsync(w, p.A), c => c.AsSpan().SequenceEqual(aByB.Row.RawCertificate));
        Assert.True(Valid(aLeaf, bRoot, Served(await ChainAsync(w, aIssuingHead)).Prepend(w.Certificate(aIssuingHead)).ToArray()));

        // Withdrawn from the root that signed it: B's CRL lists it.
        var (second, _) = await p.Cross(crls: w.SignedCrls()).WithdrawAsync(p.B.Id, aByB.Row.CertificateId, "tester");
        Assert.True(second.Row.Revoked);
        var bCrl = new X509CrlParser().ReadCrl(w.StoredCrls[p.B.CertificateId!.Value].Der);
        bCrl.Verify(KeyCodec.PublicKeyOf(bRoot));
        Assert.NotNull(bCrl.GetRevokedCertificate(Parse(aByB).SerialNumber));
        Assert.Null(bCrl.GetRevokedCertificate(Parse(bByA).SerialNumber));
        Assert.Equal(new[] { aIssuingHead, p.A.CertificateId!.Value }, await ChainAsync(w, aIssuingHead));
        Assert.Empty(await ServedCrossesAsync(w, p.A.Id));
        Assert.False(Valid(aLeaf, bRoot, Served(await ChainAsync(w, aIssuingHead)).Prepend(w.Certificate(aIssuingHead)).ToArray()));

        Assert.Equal(ErrorCodes.CaCrossCertificateState,
            (await Assert.ThrowsAsync<ResourceConflictException>(() => p.Cross().WithdrawAsync(p.A.Id, bByA.Row.CertificateId, "tester"))).Code);
        Assert.Equal(ErrorCodes.CaCrossCertificateState,
            (await Assert.ThrowsAsync<ResourceConflictException>(() => p.Cross().SetInChainsAsync(p.B.Id, bByA.Row.CertificateId, true))).Code);
        await Assert.ThrowsAsync<ResourceNotFoundException>(() => p.Cross().WithdrawAsync(p.A.Id, p.A.CertificateId!.Value, "tester"));
        // Nothing else was revoked.
        using var db = w.W.World.OpenDb();
        Assert.Equal(2, db.Certificates.Count(c => c.Revoked));

        // A new pair may be issued once both are withdrawn.
        Assert.Equal(2, (await CrossAsync(p)).Count);
    }

    /// <summary>
    /// A cross-certificate revoked through ordinary revocation (not withdrawn), one whose signing
    /// root's certificate is revoked or whose signing root is deleted, and one over a root whose
    /// own certificate is revoked, is served nowhere: not in <c>cacerts</c>, not as a bridge.
    /// </summary>
    [Fact]
    public async Task A_revoked_cross_certificate_or_one_from_a_revoked_or_deleted_root_is_not_served()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var issued = await CrossAsync(p);
        var (bByA, aByB) = (issued[0], issued[1]);
        await p.Cross().SetInChainsAsync(p.B.Id, bByA.Row.CertificateId, true);
        await p.Cross().SetInChainsAsync(p.A.Id, aByB.Row.CertificateId, true);
        Assert.Single(await ServedCrossesAsync(w, p.A.Id));

        Change(w, db =>
        {
            var row = db.Certificates.Single(c => c.CertificateId == aByB.Row.CertificateId);
            row.Revoked = true;
            row.RevocationDate = DateTime.UtcNow;
            row.RevocationReason = "KeyCompromise";
        });
        Assert.Empty(await ServedCrossesAsync(w, p.A.Id));
        Assert.DoesNotContain(aByB.Row.CertificateId, await ChainAsync(w, w.Issuing.CertificateId!.Value));
        Assert.DoesNotContain(await EstBundleAsync(w, p.A), c => c.AsSpan().SequenceEqual(aByB.Row.RawCertificate));

        Assert.Single(await ServedCrossesAsync(w, p.B.Id));
        Change(w, db => db.CertificateAuthorities.Single(c => c.Id == p.A.Id).IsDeleted = true);
        Assert.Empty(await ServedCrossesAsync(w, p.B.Id));
        Change(w, db => db.CertificateAuthorities.IgnoreQueryFilters().Single(c => c.Id == p.A.Id).IsDeleted = false);
        Assert.Single(await ServedCrossesAsync(w, p.B.Id));
        Change(w, db => db.Certificates.Single(c => c.CertificateId == p.A.CertificateId).Revoked = true);
        Assert.Empty(await ServedCrossesAsync(w, p.B.Id));
        Assert.DoesNotContain(bByA.Row.CertificateId, await ChainAsync(w, p.BIssuing.CertificateId!.Value));

        // The certified root's own certificate revoked (a compromise): it is served through no other root.
        Change(w, db => db.Certificates.Single(c => c.CertificateId == p.A.CertificateId).Revoked = false);
        Assert.Single(await ServedCrossesAsync(w, p.B.Id));
        Change(w, db => db.Certificates.Single(c => c.CertificateId == p.B.CertificateId).Revoked = true);
        Assert.Empty(await ServedCrossesAsync(w, p.B.Id));
        Assert.DoesNotContain(await EstBundleAsync(w, p.B), c => c.AsSpan().SequenceEqual(bByA.Row.RawCertificate));
    }

    /// <summary>A revocation service over the world, with CRLs signed by <see cref="RekeyWorld.SignedCrls"/>.</summary>
    private static CertificateRevocationService Revocation(RekeyWorld world)
    {
        world.W.Db.ChangeTracker.Clear();
        return new CertificateRevocationService(world.W.Db, world.W.World.Keystore, new CertificateStore(world.W.Db),
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<INotificationService>.Create(), world.SignedCrls(), NullLogger<CertificateRevocationService>.Instance);
    }

    private static (CertificateEntity Row, CaCertificateEntity History) Stored(RekeyWorld world, CaCrossCertificate cross)
    {
        using var db = world.W.World.OpenDb();
        return (db.Certificates.AsNoTracking().Single(c => c.CertificateId == cross.Row.CertificateId),
            db.CaCertificates.AsNoTracking().Single(h => h.Id == cross.History.Id));
    }

    /// <summary>
    /// Retiring root A's earlier key after a re-key ends the cross-certificates of that key. The
    /// dry run lists the one the key signed over B as a cross-certificate (cessation of operation),
    /// not as a child CA, and not the one B signed over it. After: both are revoked for cessation
    /// of operation and withdrawn (out of chains); the key's last CRL lists the one it signed, and
    /// B's CRL, generated at once, lists the one over it.
    /// </summary>
    [Fact]
    public async Task Retiring_a_roots_earlier_key_withdraws_the_cross_certificates_it_signed_and_those_over_it()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var issued = await CrossAsync(p);
        var (bByA, aByB) = (issued[0], issued[1]);
        await p.Cross().SetInChainsAsync(p.A.Id, aByB.Row.CertificateId, true);
        await p.Cross().SetInChainsAsync(p.B.Id, bByA.Row.CertificateId, true);
        var oldHead = p.A.CertificateId!.Value;
        await w.StageAsync(p.A, "ECDSA", 384, 10);
        await w.Rekey().ActivateAsync(p.A.Id, "tester");
        w.SetBaseUrl(w.Ca(p.A.Id));
        await w.Renewal().RecertifyAsync(w.Issuing.Id, null, null, "tester");

        var plan = await w.Retirement().PlanRetirementAsync(p.A.Id, 1, DateTime.UtcNow);
        Assert.Empty(plan.Blocking);
        var listed = Assert.Single(plan.StillValid, c => c.CertificateId == bByA.Row.CertificateId);
        Assert.Equal(("Cross", nameof(ModularCA.Shared.Enums.RevocationReason.CessationOfOperation)), (listed.Kind, listed.Reason));
        Assert.DoesNotContain(plan.StillValid, c => c.CertificateId == aByB.Row.CertificateId);

        // The subordinate's earlier certificate still has certificates below it: the old chains are acknowledged.
        var result = await w.Retirement().RetireKeyAsync(p.A.Id, 1, null, "tester", acknowledgeOldChains: true);

        Assert.Equal(CaKeyGenerationEntity.StateRetired, result.Generation.State);
        Assert.DoesNotContain(result.Incomplete, i => i.Contains("cross", StringComparison.OrdinalIgnoreCase));
        foreach (var cross in issued)
        {
            var (row, history) = Stored(w, cross);
            Assert.Equal((true, nameof(ModularCA.Shared.Enums.RevocationReason.CessationOfOperation)), (row.Revoked, row.RevocationReason));
            Assert.NotNull(history.WithdrawnAt);
            Assert.False(history.InChains);
        }
        var lastCrl = new X509CrlParser().ReadCrl(w.StoredCrls[oldHead].Der);
        lastCrl.Verify(KeyCodec.PublicKeyOf(w.Certificate(oldHead)));
        Assert.NotNull(lastCrl.GetRevokedCertificate(Parse(bByA).SerialNumber));
        var bCrl = new X509CrlParser().ReadCrl(w.StoredCrls[p.B.CertificateId!.Value].Der);
        bCrl.Verify(KeyCodec.PublicKeyOf(p.Certificate(p.B)));
        Assert.NotNull(bCrl.GetRevokedCertificate(Parse(aByB).SerialNumber));
        Assert.Empty(await ServedCrossesAsync(w, p.A.Id));
        Assert.Empty(await ServedCrossesAsync(w, p.B.Id));
    }

    /// <summary>
    /// Revoking a root's certificate through ordinary revocation ends the cross-certificates of its
    /// key. A hold changes nothing. Revoked for good (cessation of operation), both directions are
    /// withdrawn and revoked with the same reason, named in the answer, the revoked root's CRL
    /// listing the one it signed and the other root's CRL, generated at once, the one over its key.
    /// For a compromise of the other root's key, the one over it takes the compromise reason and
    /// the one it signed cACompromise. A cross-certificate revoked on its own is marked withdrawn.
    /// </summary>
    [Fact]
    public async Task Revoking_a_roots_certificate_withdraws_and_revokes_the_cross_certificates_of_its_key()
    {
        await using (var p = await PairAsync())
        {
            var w = p.World;
            var issued = await CrossAsync(p);
            var (bByA, aByB) = (issued[0], issued[1]);
            await p.Cross().SetInChainsAsync(p.B.Id, bByA.Row.CertificateId, true);

            await Revocation(w).HoldCertificateAsync(p.A.CertificateId, null);
            Assert.All(issued, c => Assert.Null(Stored(w, c).History.WithdrawnAt));
            Assert.True(Stored(w, bByA).History.InChains);

            var result = await Revocation(w).RevokeCertificateAsync(p.A.CertificateId, null, ModularCA.Shared.Enums.RevocationReason.CessationOfOperation, null);

            Assert.Contains(Parse(bByA).SerialNumber, result.AlsoSerialNumbers.Select(s => new BigInteger(s, 16)));
            Assert.Contains(Parse(aByB).SerialNumber, result.AlsoSerialNumbers.Select(s => new BigInteger(s, 16)));
            foreach (var cross in issued)
            {
                var (row, history) = Stored(w, cross);
                Assert.Equal((true, nameof(ModularCA.Shared.Enums.RevocationReason.CessationOfOperation)), (row.Revoked, row.RevocationReason));
                Assert.NotNull(history.WithdrawnAt);
                Assert.False(history.InChains);
            }
            var aCrl = new X509CrlParser().ReadCrl(w.StoredCrls[p.A.CertificateId!.Value].Der);
            Assert.NotNull(aCrl.GetRevokedCertificate(Parse(bByA).SerialNumber));
            var bCrl = new X509CrlParser().ReadCrl(w.StoredCrls[p.B.CertificateId!.Value].Der);
            bCrl.Verify(KeyCodec.PublicKeyOf(p.Certificate(p.B)));
            Assert.NotNull(bCrl.GetRevokedCertificate(Parse(aByB).SerialNumber));
        }

        await using (var q = await PairAsync())
        {
            var w = q.World;
            var issued = await CrossAsync(q);
            var (bByA, aByB) = (issued[0], issued[1]);

            await Revocation(w).RevokeCertificateAsync(q.B.CertificateId, null, ModularCA.Shared.Enums.RevocationReason.KeyCompromise, null);

            Assert.Equal(nameof(ModularCA.Shared.Enums.RevocationReason.KeyCompromise), Stored(w, bByA).Row.RevocationReason);
            Assert.Equal(nameof(ModularCA.Shared.Enums.RevocationReason.CACompromise), Stored(w, aByB).Row.RevocationReason);
            Assert.All(issued, c => Assert.NotNull(Stored(w, c).History.WithdrawnAt));
            var aCrl = new X509CrlParser().ReadCrl(w.StoredCrls[q.A.CertificateId!.Value].Der);
            Assert.NotNull(aCrl.GetRevokedCertificate(Parse(bByA).SerialNumber));

            // B's key is compromised through B's own certificate; A's key is not, though the
            // cross-certificate B signed over it was stamped CA compromise.
            using var db = w.W.World.OpenDb();
            Assert.NotNull(await new CompromisedKeyGuard(db).FindAsync(KeyCodec.PublicKeyOf(q.Certificate(q.B))));
            Assert.Null(await new CompromisedKeyGuard(db).FindAsync(KeyCodec.PublicKeyOf(q.Certificate(q.A))));
            Assert.Empty((await RenewalFlags.LiveSameKeyAsync(db, db.Certificates.AsNoTracking().Single(c => c.CertificateId == aByB.Row.CertificateId),
                aByB.Row.RevocationReason ?? nameof(ModularCA.Shared.Enums.RevocationReason.CACompromise), DateTime.UtcNow)).Live);
        }

        await using (var r = await PairAsync())
        {
            var w = r.World;
            var cross = Assert.Single(await CrossAsync(r, reverse: false));
            await Revocation(w).RevokeCertificateAsync(cross.Row.CertificateId, null, ModularCA.Shared.Enums.RevocationReason.Superseded, null);
            Assert.NotNull(Stored(w, cross).History.WithdrawnAt);
            Assert.False(Stored(w, cross).History.InChains);
            // Nothing else was revoked, and a new one may be issued.
            using (var db = w.W.World.OpenDb())
                Assert.Equal(1, db.Certificates.Count(c => c.Revoked));
            Assert.Single(await CrossAsync(r, reverse: false));
        }
    }

    /// <summary>
    /// A cross-certificate of B's key signed by A, revoked for key compromise, is withdrawn and
    /// revoked alone. Its compromise reaches only other cross-certificates A signed over the same
    /// key, never B's own certificates: the caller was authorized on A, the issuer. The cascade
    /// used to take every certificate of B over the key, B's self-signed root among them.
    /// </summary>
    [Fact]
    public async Task A_cross_certificate_revoked_for_compromise_does_not_revoke_the_certified_roots_own_certificates()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var cross = Assert.Single(await CrossAsync(p, reverse: false));

        var result = await Revocation(w).RevokeCertificateAsync(cross.Row.CertificateId, null, ModularCA.Shared.Enums.RevocationReason.KeyCompromise, null);

        Assert.Empty(result.AlsoSerialNumbers);
        var (row, history) = Stored(w, cross);
        Assert.Equal((true, nameof(ModularCA.Shared.Enums.RevocationReason.KeyCompromise)), (row.Revoked, row.RevocationReason));
        Assert.NotNull(history.WithdrawnAt);
        using var db = w.W.World.OpenDb();
        Assert.False(db.Certificates.Single(c => c.CertificateId == p.B.CertificateId).Revoked);
        Assert.Equal(1, db.Certificates.Count(c => c.Revoked));

        // An operator on A cannot make B's key compromised: B's key is still certified, B's own
        // certificates are not flagged, and A's next cross-certificate over it is not refused.
        Assert.Null(await new CompromisedKeyGuard(db).FindAsync(KeyCodec.PublicKeyOf(p.Certificate(p.B))));
        Assert.Empty(db.CertComplianceFindings.Where(f => f.CertificateId == p.B.CertificateId));
        Assert.Single(await CrossAsync(p, reverse: false));
    }

    /// <summary>
    /// One bridge per root. A re-keyed root serves its NewWithOld link; once a cross-certificate
    /// over its new key is turned on, the chain carries the cross-certificate instead and the
    /// link's switch is off; turning the link back on turns the cross-certificate off. Only the
    /// certified root sets the switch: the signing root is answered not found.
    /// </summary>
    [Fact]
    public async Task One_bridge_is_served_per_root_a_cross_certificate_or_the_rekey_link()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var staged = await w.StageAsync(p.A, "ECDSA", 384, 10);
        await w.Rekey().ActivateAsync(p.A.Id, "tester");
        w.SetBaseUrl(w.Ca(p.A.Id));
        var nwo = staged.Links!.Single(l => l.Kind == CaCertificateEntity.KindLinkNewWithOld).Row.CertificateId;
        var head = staged.Head.CertificateId;
        Assert.Contains(nwo, await ChainAsync(w, head));

        var plan = await p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, DateTime.UtcNow);
        var cross = Assert.Single(await p.Cross().IssueAsync(plan.ToParameters(null), null, "tester"));
        Assert.Equal(KeyId(staged.Certificate), cross.History.KeyId);
        Assert.Contains(nwo, await ChainAsync(w, head));
        Assert.DoesNotContain(cross.Row.CertificateId, await ChainAsync(w, head));

        await p.Cross().SetInChainsAsync(p.A.Id, cross.Row.CertificateId, true);
        Assert.Contains(cross.Row.CertificateId, await ChainAsync(w, head));
        Assert.DoesNotContain(nwo, await ChainAsync(w, head));
        Assert.False(w.Generations(p.A.Id).Single(g => g.Generation == 2).LinkInChains);

        await w.Rekey().SetLinkInChainsAsync(p.A.Id, 2, true);
        Assert.Contains(nwo, await ChainAsync(w, head));
        Assert.DoesNotContain(cross.Row.CertificateId, await ChainAsync(w, head));
        Assert.False((await p.Cross().GetAsync(p.A.Id, cross.Row.CertificateId)).History.InChains);

        await Assert.ThrowsAsync<ResourceNotFoundException>(() => p.Cross().SetInChainsAsync(p.B.Id, cross.Row.CertificateId, true));
        Assert.Equal(cross.Row.CertificateId, Assert.Single(await p.Cross().ListAsync(p.B.Id)).Row.CertificateId);
        Assert.Equal(cross.Row.CertificateId, Assert.Single(await p.Cross().ListAsync(p.A.Id)).Row.CertificateId);
    }

    // ── Plan refusals ──────────────────────────────────────────────────────────────────────

    /// <summary>
    /// The plan refuses a root paired with itself, an intermediate, a validity out of bounds, a
    /// negative path length, a disabled root, a root on a token, the system signing CA and a
    /// certificate changed since the plan; a path length shorter than the hierarchy is a warning;
    /// outside full mode the issue is refused before anything is signed.
    /// </summary>
    [Fact]
    public async Task The_plan_refuses_what_cannot_be_cross_certified()
    {
        await using var p = await PairAsync();
        var w = p.World;
        async Task<string?> Refused(Func<Task> act) => (await Assert.ThrowsAsync<ConfigurationValidationException>(act)).Code;
        var now = DateTime.UtcNow;

        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().PlanAsync(p.A.Id, p.A.Id, false, 3, null, null, now)));
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().PlanAsync(w.Issuing.Id, p.B.Id, false, 3, null, null, now)));
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().PlanAsync(p.A.Id, p.BIssuing.Id, false, 3, null, null, now)));
        await Refused(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 0, null, null, now));
        await Refused(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, CaCrossCertificationService.MaxValidityYears + 1, null, null, now));
        await Refused(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, -1, null, now));
        await Assert.ThrowsAsync<ResourceNotFoundException>(() => p.Cross().PlanAsync(p.A.Id, Guid.NewGuid(), false, 3, null, null, now));

        var shortPath = await p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, 0, null, now);
        Assert.Contains(shortPath.Advisories, a => a.Reason == CaCrossCertificationService.ShortPathAdvisory && a.Severity == CaKeyAdvisory.Warning);
        Assert.Equal(0, shortPath.SubjectPathLength);

        var plan = await p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, now);
        var stale = plan.ToParameters(null);
        stale.SubjectCertificateId = w.Issuing.CertificateId!.Value;
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().IssueAsync(stale, null, "tester")));
        await Assert.ThrowsAnyAsync<Exception>(() => p.Cross(gate: new FixedModeGate(ModularCA.Shared.Modes.InstanceMode.Restricted)).IssueAsync(plan.ToParameters(null), null, "tester"));
        Assert.Empty(await p.Cross().ListAsync(p.A.Id));

        Change(w, db => db.CertificateAuthorities.Single(c => c.Id == p.B.Id).IsEnabled = false);
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, now)));
        Change(w, db => db.CertificateAuthorities.Single(c => c.Id == p.B.Id).IsEnabled = true);
        Change(w, db => db.CertificateAuthorities.Single(c => c.Id == p.B.Id).KeyStorageType = "Pkcs11");
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, now)));
        Change(w, db => db.CertificateAuthorities.Single(c => c.Id == p.B.Id).KeyStorageType = "Software");
        Change(w, db => db.CertificateAuthorities.Single(c => c.Id == p.B.Id).Label = "system-signing-ca");
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, now)));
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, await Refused(() => p.Cross().PlanAsync(p.B.Id, p.A.Id, false, 3, null, null, now)));
    }

    // ── The signer ─────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// The signer's judgment of a cross-certificate it is asked to sign outside the service. One
    /// built as the service builds it is signed. Refused: a subject key that is no other root's,
    /// another subject name, another issuer name, no path length, no basic constraints, an added
    /// policy extension, a dropped extension, an authority key identifier naming another key, a
    /// validity past the signing root's, an intermediate signing, a root certifying itself, and,
    /// once one is in service, a second over the same keys.
    /// </summary>
    [Fact]
    public async Task The_signer_refuses_a_cross_certificate_it_was_not_asked_for()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var aRoot = p.Certificate(p.A);
        var bRoot = p.Certificate(p.B);
        var aHead = p.A.CertificateId!.Value;

        X509V3CertificateGenerator Build(X509Certificate subject, X509Certificate signer, X509Name? subjectName = null, X509Name? issuerName = null,
            DateTime? notAfter = null, bool pathLength = true, bool basicConstraints = true, bool inhibitAnyPolicy = false, bool dropKeyUsage = false,
            X509Certificate? akiOf = null)
        {
            var generator = new X509V3CertificateGenerator();
            generator.SetSerialNumber(BigInteger.ValueOf(Random.Shared.NextInt64(1, long.MaxValue)));
            generator.SetIssuerDN(issuerName ?? signer.SubjectDN);
            generator.SetSubjectDN(subjectName ?? subject.SubjectDN);
            var notBefore = DateTime.UtcNow.AddMinutes(-1);
            generator.SetNotBefore(notBefore < signer.NotBefore.ToUniversalTime() ? signer.NotBefore.ToUniversalTime() : notBefore);
            generator.SetNotAfter(notAfter ?? DateTime.UtcNow.AddYears(1));
            generator.SetSubjectPublicKeyInfo(subject.CertificateStructure.SubjectPublicKeyInfo);
            var extensions = subject.CertificateStructure.TbsCertificate.Extensions;
            foreach (var oid in extensions.GetExtensionOids())
            {
                if (oid.Equals(X509Extensions.BasicConstraints) || oid.Equals(X509Extensions.AuthorityKeyIdentifier)
                    || oid.Equals(X509Extensions.CrlDistributionPoints) || oid.Equals(X509Extensions.AuthorityInfoAccess)
                    || (dropKeyUsage && oid.Equals(X509Extensions.KeyUsage)))
                    continue;
                var was = extensions.GetExtension(oid);
                generator.AddExtension(oid, was.IsCritical, Asn1Object.FromByteArray(was.Value.GetOctets()));
            }
            if (basicConstraints)
                generator.AddExtension(X509Extensions.BasicConstraints, true, pathLength ? new BasicConstraints(1) : new BasicConstraints(true));
            if (inhibitAnyPolicy)
                generator.AddExtension(X509Extensions.InhibitAnyPolicy, true, DerInteger.ValueOf(0));
            generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
                X509ExtensionUtilities.CreateAuthorityKeyIdentifier((akiOf ?? signer).CertificateStructure.SubjectPublicKeyInfo));
            return generator;
        }
        X509Certificate Sign(X509V3CertificateGenerator generator, Guid key, CertificateAuthorityEntity ca)
        {
            var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(w.Certificate(key)));
            var context = SigningContext.ForCa("cross-test", SigningPurpose.CaCrossCertification, ca.Id, ca.SpaceId);
            return generator.Generate(new SigningServiceSignatureFactory(w.W.Signer, new KeyRef(key), algorithm, context));
        }
        SigningRefusedException Refused(X509V3CertificateGenerator generator, Guid? key = null, CertificateAuthorityEntity? ca = null)
            => Assert.Throws<SigningRefusedException>(() => Sign(generator, key ?? aHead, ca ?? p.A));

        var accepted = Sign(Build(bRoot, aRoot), aHead, p.A);
        SignatureVerification.VerifyCertificate(accepted, KeyCodec.PublicKeyOf(aRoot));

        var aIssuing = w.Certificate(w.Issuing.CertificateId);
        Assert.Equal(SigningRefusalReason.EvidenceRequired, Refused(Build(aIssuing, aRoot)).Reason);
        Assert.Equal(SigningRefusalReason.EvidenceRequired, Refused(Build(bRoot, aRoot, subjectName: new X509Name("CN=Someone Else"))).Reason);
        Assert.Equal(SigningRefusalReason.IssuerMismatch, Refused(Build(bRoot, aRoot, issuerName: new X509Name("CN=Someone Else"))).Reason);
        Assert.Contains("path length", Refused(Build(bRoot, aRoot, pathLength: false)).Message);
        Refused(Build(bRoot, aRoot, basicConstraints: false));
        Assert.Contains("policy", Refused(Build(bRoot, aRoot, inhibitAnyPolicy: true)).Message);
        Assert.Contains("missing", Refused(Build(bRoot, aRoot, dropKeyUsage: true)).Message);
        Assert.Contains("authority key identifier", Refused(Build(bRoot, aRoot, akiOf: bRoot)).Message);
        Refused(Build(bRoot, aRoot, notAfter: aRoot.NotAfter.ToUniversalTime().AddDays(1)));
        Assert.Contains("intermediate", Refused(Build(bRoot, aIssuing), w.Issuing.CertificateId!.Value, w.Issuing).Message);
        Assert.Equal(SigningRefusalReason.EvidenceRequired, Refused(Build(aRoot, aRoot)).Reason);
        // Another purpose's judgment is not widened: a CA certificate under the renewal purpose over another root's key is refused.
        Assert.Throws<SigningRefusedException>(() => Build(bRoot, aRoot).Generate(new SigningServiceSignatureFactory(w.W.Signer, new KeyRef(aHead),
            SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(aRoot)), SigningContext.ForCa("cross-test", SigningPurpose.CaRekey, p.A.Id, p.A.SpaceId))));

        await CrossAsync(p, reverse: false);
        var once = Refused(Build(bRoot, aRoot));
        Assert.Equal(SigningRefusalReason.EvidenceRequired, once.Reason);
        Assert.Contains("already on record", once.Message);
    }

    // ── PQC Only ───────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// PQC Only (the strict reading): with the post-quantum root's scope in the mode, nothing is
    /// cross-certified by or over the classical root, in either direction, by the plan or by the
    /// signer asked directly. Out of the mode the same pair is planned with the warning. Two
    /// post-quantum roots in the mode cross-certify both ways.
    /// </summary>
    [Fact]
    public async Task In_pqc_only_mode_nothing_classical_is_cross_certified_and_two_post_quantum_roots_are()
    {
        await using (var p = await PairAsync("ML-DSA-65", 0, bInSpaceB: true))
        {
            var w = p.World;
            var aRoot = p.Certificate(p.A);
            var bRoot = p.Certificate(p.B);
            Change(w, db => db.Spaces.Single(s => s.Id == p.B.SpaceId).PqcOnlySince = DateTime.UtcNow.AddMinutes(-1));

            await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => p.Cross().PlanAsync(p.B.Id, p.A.Id, false, 3, null, null, DateTime.UtcNow));
            await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, DateTime.UtcNow));

            X509V3CertificateGenerator Build(X509Certificate subject, X509Certificate signer)
            {
                var generator = new X509V3CertificateGenerator();
                generator.SetSerialNumber(BigInteger.ValueOf(Random.Shared.NextInt64(1, long.MaxValue)));
                generator.SetIssuerDN(signer.SubjectDN);
                generator.SetSubjectDN(subject.SubjectDN);
                generator.SetNotBefore(signer.NotBefore.ToUniversalTime().AddSeconds(1));
                generator.SetNotAfter(DateTime.UtcNow.AddYears(1));
                generator.SetSubjectPublicKeyInfo(subject.CertificateStructure.SubjectPublicKeyInfo);
                var extensions = subject.CertificateStructure.TbsCertificate.Extensions;
                foreach (var oid in extensions.GetExtensionOids())
                    if (!oid.Equals(X509Extensions.BasicConstraints) && !oid.Equals(X509Extensions.AuthorityKeyIdentifier)
                        && !oid.Equals(X509Extensions.CrlDistributionPoints) && !oid.Equals(X509Extensions.AuthorityInfoAccess))
                        generator.AddExtension(oid, extensions.GetExtension(oid).IsCritical, Asn1Object.FromByteArray(extensions.GetExtension(oid).Value.GetOctets()));
                generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(1));
                generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(signer.CertificateStructure.SubjectPublicKeyInfo));
                return generator;
            }
            SigningRefusedException Refused(X509Certificate subject, X509Certificate signer, CertificateAuthorityEntity ca)
                => Assert.Throws<SigningRefusedException>(() => Build(subject, signer).Generate(new SigningServiceSignatureFactory(w.W.Signer,
                    new KeyRef(ca.CertificateId!.Value), SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(signer)),
                    SigningContext.ForCa("cross-test", SigningPurpose.CaCrossCertification, ca.Id, ca.SpaceId))));
            Assert.Contains("classical", Refused(bRoot, aRoot, p.A).Message);
            Assert.Contains("classical", Refused(aRoot, bRoot, p.B).Message);
            Assert.Empty(await p.Cross().ListAsync(p.A.Id));

            Change(w, db => db.Spaces.Single(s => s.Id == p.B.SpaceId).PqcOnlySince = null);
            var plan = await p.Cross().PlanAsync(p.B.Id, p.A.Id, true, 3, null, null, DateTime.UtcNow);
            Assert.Contains(plan.Advisories, a => a.Reason == CaCrossCertificationService.MixedFamiliesAdvisory);
        }

        await using (var q = await PairAsync("ML-DSA-87", 0, aAlgorithm: "ML-DSA-65", aSize: 0))
        {
            var w = q.World;
            var (_, bLeaf) = await w.LeafAsync(q.B, "b-direct");
            Change(w, db => db.Spaces.Single(s => s.Id == w.W.SpaceId).PqcOnlySince = DateTime.UtcNow.AddMinutes(-1));
            var plan = await q.Cross().PlanAsync(q.B.Id, q.A.Id, true, 3, null, null, DateTime.UtcNow);
            Assert.DoesNotContain(plan.Advisories, a => a.Reason == CaCrossCertificationService.MixedFamiliesAdvisory);
            var issued = await q.Cross().IssueAsync(plan.ToParameters(null), null, "tester");
            Assert.Equal(2, issued.Count);
            Assert.All(issued, c => Assert.True(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(Parse(c)))));
            Assert.True(Valid(bLeaf, q.Certificate(q.A), Parse(issued[0])));
        }
    }

    // ── Ceremony, stop and resume ──────────────────────────────────────────────────────────

    private static Guid SeedCeremony(RekeyWorld world, CrossCertifyCeremonyParameters parameters, Guid? target = null, string status = "Approved")
    {
        var ceremony = new KeyCeremonyEntity
        {
            Id = Guid.NewGuid(), OperationType = CrossCertifyCeremonyParameters.OperationType, Description = "seed", Status = status, SpaceId = null,
            TargetEntityId = (target ?? parameters.SubjectCaId).ToString(), ParametersJson = JsonSerializer.Serialize(parameters, SafeJsonOptions.Stored),
            RequiredApprovals = 1, CurrentApprovals = 1, ExpiresAt = DateTime.UtcNow.AddHours(1),
        };
        Change(world, db => db.KeyCeremonies.Add(ceremony));
        return ceremony.Id;
    }

    /// <summary>
    /// Where a scope requires a key ceremony, the signer signs no cross-certificate without one
    /// and none under a ceremony that approved something else. Under the approved ceremony: a stop
    /// before the second direction is signed leaves the first stored, and running again resumes it
    /// (not signed again) and signs the second; a third run signs nothing. A stop after the signer
    /// signed but before the row was written leaves the certificate in the journal only, and the
    /// rerun signs a new one: the signer's once-only check reads the rows.
    /// </summary>
    [Fact]
    public async Task Under_a_ceremony_a_stop_is_completed_by_running_again()
    {
        await using var p = await PairAsync();
        var w = p.World;
        var plan = await p.Cross().PlanAsync(p.B.Id, p.A.Id, true, 3, null, null, DateTime.UtcNow);
        var parameters = plan.ToParameters(null);
        Change(w, db => db.Spaces.Single(s => s.Id == w.W.SpaceId).RequireKeyCeremony = true);

        var none = await Assert.ThrowsAsync<SigningRefusedException>(() => p.Cross().IssueAsync(parameters, null, "tester"));
        Assert.Equal(SigningRefusalReason.CeremonyRequired, none.Reason);
        var other = SeedCeremony(w, parameters, target: p.A.Id);
        Assert.Equal(SigningRefusalReason.CeremonyNotApproved, (await Assert.ThrowsAsync<SigningRefusedException>(() => p.Cross().IssueAsync(parameters, other, "tester"))).Reason);
        var pending = SeedCeremony(w, parameters, status: "Pending");
        Assert.Equal(SigningRefusalReason.CeremonyNotApproved, (await Assert.ThrowsAsync<SigningRefusedException>(() => p.Cross().IssueAsync(parameters, pending, "tester"))).Reason);
        var longer = plan.ToParameters(null);
        longer.SubjectPathLength = 0;
        var mismatched = SeedCeremony(w, longer);
        Assert.Equal(SigningRefusalReason.CeremonyNotApproved, (await Assert.ThrowsAsync<SigningRefusedException>(() => p.Cross().IssueAsync(parameters, mismatched, "tester"))).Reason);
        Assert.Empty(await p.Cross().ListAsync(p.A.Id));

        var ceremony = SeedCeremony(w, parameters);
        var crossCalls = 0;
        var stopping = StoppingSigner.Over(w.W.Signer, nameof(ISigningService.SignAsync), after: false,
            when: args => ((SigningContext)args[3]!).Purpose == SigningPurpose.CaCrossCertification && ++crossCalls == 2);
        await Assert.ThrowsAnyAsync<Exception>(() => p.Cross(stopping).IssueAsync(parameters, ceremony, "tester"));
        var first = Assert.Single(await p.Cross().ListAsync(p.B.Id), c => c.History.CertificateAuthorityId == p.B.Id);
        Assert.Equal(ceremony, first.History.CeremonyId);
        Assert.DoesNotContain(await p.Cross().ListAsync(p.A.Id), c => c.History.CertificateAuthorityId == p.A.Id);

        var resumed = await p.Cross().IssueAsync(parameters, ceremony, "tester");
        Assert.Equal(2, resumed.Count);
        Assert.True(resumed[0].Resumed);
        Assert.Equal(first.Row.CertificateId, resumed[0].Row.CertificateId);
        Assert.False(resumed[1].Resumed);
        Assert.Equal(ceremony, resumed[1].History.CeremonyId);
        var third = await p.Cross().IssueAsync(parameters, ceremony, "tester");
        Assert.All(third, c => Assert.True(c.Resumed));
        int Journaled() => w.Sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate).Select(r => CertificatePayload.Decode(r.Record.Payload))
            .Count(c => c.Context?.Purpose == nameof(SigningPurpose.CaCrossCertification));
        Assert.Equal(2, Journaled());

        // Signed and journaled, then stopped before the row was written.
        foreach (var cross in resumed)
            await p.Cross().WithdrawAsync(p.A.Id, cross.Row.CertificateId, "tester");
        var again = await p.Cross().PlanAsync(p.B.Id, p.A.Id, false, 3, null, null, DateTime.UtcNow);
        var single = again.ToParameters(null);
        var next = SeedCeremony(w, single);
        var afterSign = StoppingSigner.Over(w.W.Signer, nameof(ISigningService.SignAsync), after: true,
            when: args => ((SigningContext)args[3]!).Purpose == SigningPurpose.CaCrossCertification);
        await Assert.ThrowsAnyAsync<Exception>(() => p.Cross(afterSign).IssueAsync(single, next, "tester"));
        Assert.Equal(3, Journaled());
        Assert.DoesNotContain(await p.Cross().ListAsync(p.B.Id), c => c.History.CeremonyId == next);
        var rerun = Assert.Single(await p.Cross().IssueAsync(single, next, "tester"));
        Assert.False(rerun.Resumed);
        Assert.Equal(4, Journaled());
    }

    /// <summary>The plan's refusal for a root in a disabled space does not name the space: this path has no reader to fence by.</summary>
    [Fact]
    public async Task The_plan_refusal_for_a_root_in_a_disabled_space_does_not_name_the_space()
    {
        await using var p = await PairAsync(bInSpaceB: true);
        var w = p.World;
        string spaceName = "";
        Change(w, db =>
        {
            var space = db.Spaces.Single(s => s.Id == w.W.World.SpaceB);
            space.IsEnabled = false;
            spaceName = space.Name;
        });

        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => p.Cross().PlanAsync(p.A.Id, p.B.Id, false, 3, null, null, DateTime.UtcNow));

        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, refused.Code);
        Assert.Contains("The space that holds CA", refused.Message);
        Assert.DoesNotContain(spaceName, refused.Message);
    }
}
