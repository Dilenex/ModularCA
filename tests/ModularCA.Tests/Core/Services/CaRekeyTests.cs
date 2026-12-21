using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The re-key of an intermediate CA (<c>docs/plans/ca-rekey-design.md</c>, slice 2) over the
/// product's own services and the in-process signer with a journal: the procedure, what each key
/// signs before and after activation, the signer's refusals (mirroring those of a renewal), the
/// ceremony, PQC Only, and a stop between any two steps.
/// </summary>
public sealed class CaRekeyTests
{
    private static string KeyId(X509Certificate certificate)
        => Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded()));

    private static SigningRefusedException Refused(Func<object> act)
        => Assert.Throws<SigningRefusedException>(() => act());

    // ── The procedure, and what each key answers for ──────────────────────────────────────

    /// <summary>
    /// The relying-party view. An intermediate is re-keyed (to a classical key and to ML-DSA):
    /// staged, it changes nothing; activated, the CA issues under the new key, and a leaf of each
    /// key chains to the unchanged root. The earlier key's leaf gets its OCSP answer from the
    /// earlier key's responder (revoked once revoked) and is on the earlier key's CRL, at the CA's
    /// label; the new key's leaf from the new key's responder, with CRLs at <c>{label}.g2</c>. The
    /// earlier key signs no leaf; the journal records the three key operations and verifies.
    /// </summary>
    [Theory]
    [InlineData("ECDSA", 384)]
    [InlineData("ML-DSA-65", 0)]
    public async Task An_intermediate_is_rekeyed_and_each_key_answers_for_what_it_issued(string algorithm, int size)
    {
        await using var world = await RekeyWorld.CreateAsync();
        var issuing = world.Issuing;
        var root = world.Certificate(world.Root.CertificateId);
        var oldHead = issuing.CertificateId!.Value;
        var oldCertificate = world.Certificate(oldHead);
        var oldResponder = world.Ca(issuing.Id).OcspResponderCertificateId!.Value;
        var (oldLeafRow, oldLeaf) = await world.LeafAsync(issuing, "before-rekey");

        // Stage.
        var staged = await world.StageAsync(issuing, algorithm, size);
        var newHead = staged.Head.CertificateId;
        var newCertificate = staged.Certificate;
        Assert.Equal(CaKeyGenerationEntity.StateStaged, staged.Generation.State);
        Assert.Equal(2, staged.Generation.Generation);
        Assert.Equal(oldHead, world.Ca(issuing.Id).CertificateId);
        Assert.Equal(oldCertificate.SubjectDN.GetEncoded(), newCertificate.SubjectDN.GetEncoded());
        Assert.Equal(root.SubjectDN.GetEncoded(), newCertificate.IssuerDN.GetEncoded());
        Assert.NotEqual(KeyId(oldCertificate), KeyId(newCertificate));
        Assert.Equal(0, newCertificate.GetBasicConstraints());
        SignatureVerification.VerifyCertificate(newCertificate, KeyCodec.PublicKeyOf(root));
        Assert.Equal(X509ExtensionUtilities.CreateSubjectKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(newCertificate))).GetKeyIdentifier(),
            SubjectKeyIdentifier.GetInstance(Asn1Object.FromByteArray(newCertificate.GetExtensionValue(X509Extensions.SubjectKeyIdentifier).GetOctets())).GetKeyIdentifier());
        // Staged: the CA still issues with its earlier key, and the new key signs nothing.
        var (_, stagedLeaf) = await world.LeafAsync(issuing, "while-staged");
        SignatureVerification.VerifyCertificate(stagedLeaf, KeyCodec.PublicKeyOf(oldCertificate));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(issuing, newHead))).Reason);

        // Activate.
        var activation = await world.Rekey().ActivateAsync(issuing.Id, "tester");
        Assert.Empty(activation.Incomplete);
        var ca = world.Ca(issuing.Id);
        Assert.Equal(newHead, ca.CertificateId);
        Assert.NotNull(ca.OcspResponderCertificateId);
        Assert.NotEqual(oldResponder, ca.OcspResponderCertificateId);
        var generations = world.Generations(issuing.Id);
        Assert.Equal(new[] { CaKeyGenerationEntity.StateRevocationOnly, CaKeyGenerationEntity.StateActive }, generations.Select(g => g.State).ToArray());
        Assert.Equal(oldHead, generations[0].HeadCertificateId);
        Assert.Equal(oldResponder, generations[0].OcspResponderCertificateId);
        using (var db = world.W.World.OpenDb())
        {
            Assert.Single(db.SigningProfiles.Where(p => p.IssuerId == newHead));
            Assert.Empty(db.SigningProfiles.Where(p => p.IssuerId == oldHead));
            Assert.Single(db.CrlConfigurations.Where(c => c.CaCertificateId == oldHead && !c.IsDelta));
            Assert.Single(db.CrlConfigurations.Where(c => c.CaCertificateId == newHead && !c.IsDelta));
            Assert.Equal(RekeyWorld.BaseUrl, db.CaServiceUrls.Single(u => u.CaCertificateId == newHead).PublicBaseUrl);
            // Each key's CRL covers what that key issued, at its own address.
            Assert.Equal(new[] { oldHead }, await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, oldHead, oldCertificate));
            Assert.Equal(new[] { newHead }, await IssuerChainResolver.SameKeyCaCertificateIdsAsync(db, newHead, newCertificate));
            var urls = new CaServiceUrlService(db);
            Assert.Equal($"{RekeyWorld.BaseUrl}/crl/{ca.Label}", Assert.Single((await urls.ResolveForCaAsync(oldHead)).CdpUrls));
            Assert.Equal($"{RekeyWorld.BaseUrl}/crl/{ca.Label}.g2", Assert.Single((await urls.ResolveForCaAsync(newHead)).CdpUrls));
            Assert.Equal(oldHead, await CaKeyRing.ResolveLabelAsync(db, ca.Label!));
            Assert.Equal(newHead, await CaKeyRing.ResolveLabelAsync(db, $"{ca.Label}.g2"));
        }
        Assert.Contains(newHead, world.Crls.Generated);
        Assert.Contains(oldHead, world.Crls.Generated);

        // After: issuance is the new key's; both leaves chain to the root.
        var (newLeafRow, newLeaf) = await world.LeafAsync(issuing, "after-rekey");
        Assert.Equal(newHead, newLeafRow.IssuerCertificateId);
        SignatureVerification.VerifyCertificate(newLeaf, KeyCodec.PublicKeyOf(newCertificate));
        SignatureVerification.VerifyCertificate(oldLeaf, KeyCodec.PublicKeyOf(oldCertificate));
        SignatureVerification.VerifyCertificate(oldCertificate, KeyCodec.PublicKeyOf(root));
        SignatureVerification.VerifyCertificate(newCertificate, KeyCodec.PublicKeyOf(root));

        // The earlier key signs no leaf, and both sign their CRLs.
        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(issuing, oldHead));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, refused.Reason);
        Assert.Contains("revocation-only", refused.Message);
        var oldCrl = world.SignCrl(issuing, oldHead, 1_000);
        SignatureVerification.VerifyCrl(oldCrl, KeyCodec.PublicKeyOf(oldCertificate));
        var newCrl = world.SignCrl(issuing, newHead, 1_001);
        SignatureVerification.VerifyCrl(newCrl, KeyCodec.PublicKeyOf(newCertificate));

        // OCSP: each leaf by its own key's responder.
        var (oldStatus, oldResponse) = await world.OcspAsync(oldCertificate, oldLeaf.SerialNumber);
        Assert.Null(oldStatus);
        var oldResponderCertificate = world.Certificate(oldResponder);
        Assert.True(SignatureVerification.VerifyRaw(oldResponse.SignatureAlgorithm, KeyCodec.PublicKeyOf(oldResponderCertificate), oldResponse.GetTbsResponseData(), oldResponse.GetSignature()));
        Assert.Null(OcspResponderRules.IssuerProblem(oldResponderCertificate, oldCertificate));
        var (newStatus, newResponse) = await world.OcspAsync(newCertificate, newLeaf.SerialNumber);
        Assert.Null(newStatus);
        var newResponderCertificate = world.Certificate(ca.OcspResponderCertificateId);
        Assert.True(SignatureVerification.VerifyRaw(newResponse.SignatureAlgorithm, KeyCodec.PublicKeyOf(newResponderCertificate), newResponse.GetTbsResponseData(), newResponse.GetSignature()));
        Assert.False(SignatureVerification.VerifyRaw(newResponse.SignatureAlgorithm, KeyCodec.PublicKeyOf(newResponderCertificate), oldResponse.GetTbsResponseData(), oldResponse.GetSignature()));
        Assert.Null(OcspResponderRules.IssuerProblem(newResponderCertificate, newCertificate));

        // The earlier key's leaf, revoked: the earlier responder says so, and its CRL lists it.
        using (var db = world.W.World.OpenDb())
        {
            var row = db.Certificates.Single(c => c.CertificateId == oldLeafRow.CertificateId);
            row.Revoked = true;
            row.RevocationReason = "KeyCompromise";
            row.RevocationDate = DateTime.UtcNow;
            db.SaveChanges();
        }
        Assert.IsType<RevokedStatus>((await world.OcspAsync(oldCertificate, oldLeaf.SerialNumber)).Status);
        Assert.NotNull(world.SignCrl(issuing, oldHead, 1_002, oldLeaf.SerialNumber).GetRevokedCertificate(oldLeaf.SerialNumber));

        // The signer lists both keys with their states.
        var keys = await world.W.Signer.ListKeysAsync(SigningContext.ForCa("rekey-test", SigningPurpose.Certificate, issuing.Id, issuing.SpaceId));
        Assert.Equal((2, CaKeyGenerationEntity.StateActive), (X509Find(keys, newHead).Generation, X509Find(keys, newHead).State));
        Assert.Equal((1, CaKeyGenerationEntity.StateRevocationOnly), (X509Find(keys, oldHead).Generation, X509Find(keys, oldHead).State));
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, X509Find(keys, oldResponder).State);

        // The journal: committed, then revocation-only for the earlier key, then active for the new one.
        var operations = world.KeyOperations();
        Assert.Equal(new[] { KeyOperationKind.Committed, KeyOperationKind.RevocationOnly, KeyOperationKind.Activated }, operations.Select(o => o.KeyOp).ToArray());
        Assert.Equal(KeyId(newCertificate), Convert.ToHexStringLower(operations[0].CaKey));
        Assert.Equal(KeyId(oldCertificate), Convert.ToHexStringLower(operations[1].CaKey));
        Assert.Equal(KeyId(newCertificate), Convert.ToHexStringLower(operations[1].RelatedKey!));
        Assert.All(operations, o => Assert.Equal(issuing.Id.ToString("D"), o.Ca));
        var certificateRecord = world.Sandbox.Records().Where(r => r.Record.Type == RecordType.Certificate)
            .Select(r => CertificatePayload.Decode(r.Record.Payload)).Single(p => new BigInteger(1, p.Serial).Equals(newCertificate.SerialNumber));
        Assert.True(certificateRecord.IsCa);
        Assert.Equal("CaRekey", certificateRecord.Context!.Purpose);
        Assert.Equal(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(root)).GetDerEncoded()), certificateRecord.CaKey);
        await world.Journal!.DisposeAsync();
        Assert.Null(world.Sandbox.Verify().Fault);
    }

    private static KeyInfo X509Find(IReadOnlyList<KeyInfo> keys, Guid certificateId) => Assert.Single(keys, k => k.Key.CertificateId == certificateId);

    /// <summary>The renewal purpose still refuses another key: renewing a CA over its staged new key is refused.</summary>
    [Fact]
    public async Task A_renewal_does_not_certify_the_new_key()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var staged = await world.StageAsync(world.Issuing);
        var current = world.Certificate(world.Issuing.CertificateId);
        var root = world.Certificate(world.Root.CertificateId);
        var tbs = RekeyTbs(current, root, staged.Certificate.CertificateStructure.SubjectPublicKeyInfo);
        var context = SigningContext.ForCa("rekey-test", SigningPurpose.CaCertificateRenewal, world.Root.Id, world.Root.SpaceId);

        var refused = Refused(() => tbs.Generate(new SigningServiceSignatureFactory(world.W.Signer, new KeyRef(world.Root.CertificateId!.Value),
            SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(root)), context)));

        Assert.Equal(SigningRefusalReason.EvidenceRequired, refused.Reason);
    }

    // ── The signer's judgment ──────────────────────────────────────────────────────────────

    /// <summary>A certificate generator over the new key that repeats <paramref name="current"/>, as the service builds it.</summary>
    private static X509V3CertificateGenerator RekeyTbs(X509Certificate current, X509Certificate parent, SubjectPublicKeyInfo newKey,
        Action<X509V3CertificateGenerator, DerObjectIdentifier, X509Extension>? extension = null, X509Name? subject = null, X509Name? issuer = null,
        DateTime? notAfter = null, BigInteger? serial = null)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(serial ?? BigInteger.ValueOf(Random.Shared.NextInt64(1, long.MaxValue)));
        generator.SetIssuerDN(issuer ?? parent.SubjectDN);
        generator.SetSubjectDN(subject ?? current.SubjectDN);
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        generator.SetNotAfter(notAfter ?? current.NotAfter.ToUniversalTime().AddDays(-1));
        generator.SetSubjectPublicKeyInfo(newKey);
        var extensions = current.CertificateStructure.TbsCertificate.Extensions;
        foreach (var oid in extensions.GetExtensionOids())
        {
            var was = extensions.GetExtension(oid);
            if (extension != null)
            {
                extension(generator, oid, was);
                continue;
            }
            if (oid.Equals(X509Extensions.SubjectKeyIdentifier))
                generator.AddExtension(oid, was.IsCritical, X509ExtensionUtilities.CreateSubjectKeyIdentifier(newKey));
            else if (oid.Equals(X509Extensions.AuthorityKeyIdentifier))
                generator.AddExtension(oid, was.IsCritical, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(parent))));
            else
                generator.AddExtension(oid, was.IsCritical, Asn1Object.FromByteArray(was.Value.GetOctets()));
        }
        return generator;
    }

    /// <summary>A new key for <paramref name="ca"/> generated by the signer for a re-key, under <paramref name="ceremonyId"/> when given.</summary>
    private static Task<GeneratedKey> NewKeyAsync(RekeyWorld world, CertificateAuthorityEntity ca, string algorithm = "ECDSA", string size = "P-384", Guid? ceremonyId = null, ISigningService? signer = null)
        => (signer ?? world.W.Signer).GenerateKeyAsync(new KeySpec(algorithm, size, Usage: KeySpec.RekeyUsage),
            SigningContext.ForScope("rekey-test", SigningPurpose.Ceremony, ca.SpaceId, ca.Id, ceremonyId));

    /// <summary>Has <paramref name="signerCa"/>'s key sign <paramref name="generator"/> under <paramref name="purpose"/> (CaRekey by default).</summary>
    private static X509Certificate SignAs(RekeyWorld world, CertificateAuthorityEntity signerCa, X509V3CertificateGenerator generator,
        SigningPurpose purpose = SigningPurpose.CaRekey, Guid? ceremonyId = null)
    {
        var key = world.Ca(signerCa.Id).CertificateId!.Value;
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(world.Certificate(key)));
        var context = SigningContext.ForCa("rekey-test", purpose, signerCa.Id, signerCa.SpaceId) with { CeremonyId = ceremonyId };
        return generator.Generate(new SigningServiceSignatureFactory(world.W.Signer, new KeyRef(key), algorithm, context));
    }

    /// <summary>
    /// What the signer refuses under <see cref="SigningPurpose.CaRekey"/>, as it refuses a renewal:
    /// another subject, a widened path length, a changed or added extension, a subject key
    /// identifier that is not the new key's, a parent that is not the CA's, a key the signer did not
    /// generate for the re-key, and a second certification; and what it refuses elsewhere for a
    /// re-key key: a <c>cA=TRUE</c> certificate under the plain certificate purpose, and a self-signature.
    /// </summary>
    [Fact]
    public async Task The_signer_certifies_a_new_key_only_as_a_rekey_of_that_ca_by_its_parent()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var current = world.Certificate(world.Issuing.CertificateId);
        var root = world.Certificate(world.Root.CertificateId);
        var generated = await NewKeyAsync(world, world.Issuing);
        var newKey = SubjectPublicKeyInfo.GetInstance(generated.PublicKeyDer);

        // Another subject.
        Assert.Equal(SigningRefusalReason.EvidenceRequired,
            Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey, subject: new X509Name("CN=Somebody Else, O=Acme, C=US")))).Reason);
        // A widened path length.
        var widened = Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey, (g, oid, was) =>
            g.AddExtension(oid, was.IsCritical, oid.Equals(X509Extensions.BasicConstraints) ? new BasicConstraints(3) : Asn1Object.FromByteArray(was.Value.GetOctets())))));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, widened.Reason);
        Assert.Contains("path length", widened.Message);
        // A changed extension: key usage.
        var changed = Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey, (g, oid, was) =>
            g.AddExtension(oid, was.IsCritical, oid.Equals(X509Extensions.KeyUsage) ? new KeyUsage(KeyUsage.KeyCertSign) : Asn1Object.FromByteArray(was.Value.GetOctets())))));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, changed.Reason);
        Assert.Contains(X509Extensions.KeyUsage.Id, changed.Message);
        // A subject key identifier that names the earlier key.
        var oldSki = Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey, (g, oid, was) =>
            g.AddExtension(oid, was.IsCritical, Asn1Object.FromByteArray(was.Value.GetOctets())))));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, oldSki.Reason);
        Assert.Contains("subject key identifier", oldSki.Message);
        // An added extension.
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, Refused(() =>
        {
            var g = RekeyTbs(current, root, newKey);
            g.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(KeyPurposeID.id_kp_serverAuth));
            return SignAs(world, world.Root, g);
        }).Reason);
        // A validity past the parent's.
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted,
            Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey, notAfter: root.NotAfter.ToUniversalTime().AddDays(1)))).Reason);
        // The current serial.
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted,
            Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey, serial: current.SerialNumber))).Reason);

        // The wrong parent: another root of the instance, naming itself as the issuer.
        var other = await world.W.Creation.CreateRootAsync("Other Root", "Acme", null, null, null, "US", "ECDSA", 256, 10, null, world.W.SpaceId);
        var otherCertificate = world.Certificate(other.CertificateId);
        var wrongParent = Refused(() => SignAs(world, other, RekeyTbs(current, otherCertificate, newKey)));
        Assert.Equal(SigningRefusalReason.CaMismatch, wrongParent.Reason);
        Assert.Contains("is not the parent", wrongParent.Message);

        // A key from outside the signer, and a key generated for a new CA rather than a re-key.
        var outside = KeyCodec.SubjectPublicKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384").Public);
        Assert.Equal(SigningRefusalReason.EvidenceRequired, Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, outside))).Reason);
        var forNewCa = await world.W.Signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-384"), SigningContext.ForScope("rekey-test", SigningPurpose.Ceremony, world.W.SpaceId));
        Assert.Equal(SigningRefusalReason.EvidenceRequired,
            Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, SubjectPublicKeyInfo.GetInstance(forNewCa.PublicKeyDer)))).Reason);

        // A re-key key is not certified as a CA under the plain certificate purpose, and does not sign itself.
        var plain = Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey), SigningPurpose.Certificate));
        Assert.Equal(SigningRefusalReason.EvidenceRequired, plain.Reason);
        Assert.Contains(nameof(SigningPurpose.CaRekey), plain.Message);
        var selfSigned = Refused(() => RekeyTbs(current, current, newKey, issuer: current.SubjectDN).Generate(new SigningServiceSignatureFactory(world.W.Signer, generated.Key,
            SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKey(generated.PublicKeyDer)),
            SigningContext.ForScope("rekey-test", SigningPurpose.Ceremony, world.Issuing.SpaceId, world.Issuing.Id))));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, selfSigned.Reason);

        // The certificate as the service builds it is signed, once.
        var certificate = SignAs(world, world.Root, RekeyTbs(current, root, newKey));
        SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(root));
        var again = Refused(() => SignAs(world, world.Root, RekeyTbs(current, root, newKey)));
        Assert.Equal(SigningRefusalReason.EvidenceRequired, again.Reason);
        Assert.Contains("already certified", again.Message);
    }

    /// <summary>
    /// The signer generates a re-key key only for a CA whose key it holds in software, under a
    /// ceremony context naming that CA; the node and the signer refuse a Composite ML-DSA key for
    /// the system signing CA (whose key signs the keystore files and the journal), and the node a
    /// token key, a CA with no public base URL and one with certificates not linked to their
    /// issuer, before anything.
    /// </summary>
    [Fact]
    public async Task A_composite_system_key_a_token_key_and_a_ca_the_crls_could_not_tell_apart_are_not_rekeyed()
    {
        await using var world = await RekeyWorld.CreateAsync();
        using (var db = world.W.World.OpenDb())
        {
            // As bootstrap makes it: the label, and an instance root in no space.
            var system = db.CertificateAuthorities.Single(c => c.Id == world.Root.Id);
            system.Label = "system-signing-ca";
            system.SpaceId = null;
            db.SaveChanges();
        }

        var root = await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().PlanAsync(world.Root.Id, "MLDSA65-ECDSA-P384-SHA512", 0, 3, DateTime.UtcNow));
        Assert.Equal(ErrorCodes.CaRekeyNotBuiltForCa, root.Code);
        Assert.Contains("Composite", root.Message);
        var signerRoot = await Assert.ThrowsAsync<SigningRefusedException>(() => NewKeyAsync(world, world.Root, "MLDSA65-ECDSA-P384-SHA512", string.Empty));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, signerRoot.Reason);
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => world.W.Signer.GenerateKeyAsync(
            new KeySpec("ECDSA", "P-384", Usage: KeySpec.RekeyUsage), SigningContext.ForCa("rekey-test", SigningPurpose.Infrastructure, world.Issuing.Id, world.Issuing.SpaceId)))).Reason);

        using (var db = world.W.World.OpenDb())
        {
            db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).KeyStorageType = "Pkcs11";
            db.SaveChanges();
        }
        Assert.Equal(ErrorCodes.CaRekeyHsmKeyUnsupported,
            (await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow))).Code);
        Assert.Equal(SigningRefusalReason.OperationUnsupported, (await Assert.ThrowsAsync<SigningRefusedException>(() => NewKeyAsync(world, world.Issuing))).Reason);
        using (var db = world.W.World.OpenDb())
        {
            db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).KeyStorageType = "Software";
            db.CaServiceUrls.Single(u => u.CaCertificateId == world.Issuing.CertificateId).PublicBaseUrl = null;
            db.SaveChanges();
        }
        Assert.Equal(ErrorCodes.CaRekeyNeedsPublicBaseUrl,
            (await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow))).Code);

        world.SetBaseUrl(world.Issuing);
        var (leaf, _) = await world.LeafAsync(world.Issuing, "unlinked");
        using (var db = world.W.World.OpenDb())
        {
            db.Certificates.Single(c => c.CertificateId == leaf.CertificateId).IssuerCertificateId = null;
            db.SaveChanges();
        }
        Assert.Equal(ErrorCodes.CaRekeyUnlinkedCertificates,
            (await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow))).Code);
        Assert.DoesNotContain(world.Generations(world.Issuing.Id), g => g.Generation > 1);
    }

    /// <summary>One re-key at a time: a second plan, and a second stage under other parameters, are refused while one is staged.</summary>
    [Fact]
    public async Task A_second_rekey_is_refused_while_one_is_under_way()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var staged = await world.StageAsync(world.Issuing);

        var plan = await Assert.ThrowsAsync<ResourceConflictException>(() => world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow));
        Assert.Equal(ErrorCodes.CaRekeyInProgress, plan.Code);
        var parameters = new RekeyCaCeremonyParameters
        {
            CaId = world.Issuing.Id, CurrentCertificateId = world.Issuing.CertificateId!.Value, KeyAlgorithm = "ECDSA", KeySize = 384,
            NotAfter = DateTime.UtcNow.AddYears(1), SpaceId = world.Issuing.SpaceId,
        };
        Assert.Equal(ErrorCodes.CaRekeyInProgress,
            (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Rekey().StageAsync(world.Issuing.Id, parameters, Guid.NewGuid(), "tester"))).Code);
        // The same call again (no ceremony) answers with the staged key.
        var resumed = await world.Rekey().StageAsync(world.Issuing.Id, parameters, null, "tester");
        Assert.True(resumed.Resumed);
        Assert.Equal(staged.Generation.Id, resumed.Generation.Id);
    }

    // ── The ceremony ───────────────────────────────────────────────────────────────────────

    private static Guid StrictSpace(RekeyWorld world)
    {
        var id = Guid.NewGuid();
        world.W.Db.Spaces.Add(new SpaceEntity { Id = id, Name = "strict-rekey", Slug = "strict-rekey", RequireKeyCeremony = true });
        world.W.Db.SaveChanges();
        return id;
    }

    private static Guid Ceremony(RekeyWorld world, string operation, Guid spaceId, RekeyCaCeremonyParameters? parameters = null, Guid? target = null, string status = "Approved")
    {
        var id = Guid.NewGuid();
        world.W.Db.KeyCeremonies.Add(new KeyCeremonyEntity
        {
            Id = id, OperationType = operation, Description = "rekey test", Status = status, SpaceId = spaceId,
            TargetEntityId = (target ?? parameters?.CaId)?.ToString() ?? string.Empty,
            RequiredApprovals = 1, CurrentApprovals = 1, ExpiresAt = DateTime.UtcNow.AddHours(1),
            ParametersJson = parameters == null ? "{}" : System.Text.Json.JsonSerializer.Serialize(parameters, SafeJsonOptions.Stored),
        });
        world.W.Db.SaveChanges();
        world.W.Db.ChangeTracker.Clear();
        return id;
    }

    /// <summary>
    /// Where the CA's scope requires a key ceremony: no key without an approved <c>RekeyCa</c>
    /// ceremony for that CA and that key, no certificate under another ceremony than the key's,
    /// and the re-key and its activation run under the one that approved them.
    /// </summary>
    [Fact]
    public async Task Where_the_scope_requires_a_ceremony_the_signer_holds_the_rekey_to_the_approved_one()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var strict = StrictSpace(world);
        var w = world.W;
        var root = await w.Creation.CreateRootAsync("Strict Rekey Root", "Acme", null, null, null, "US", "ECDSA", 256, 10, null, strict,
            ceremonyId: Ceremony(world, "CreateRootCA", strict));
        w.Db.ChangeTracker.Clear();
        var issuing = await w.Creation.CreateIntermediateAsync(root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "Strict Rekey Issuing", "Acme", null, null, null, "US", "ECDSA", 256, 5, null, strict, ceremonyId: Ceremony(world, "CreateIntermediateCA", strict));
        world.SetBaseUrl(issuing);
        var plan = await world.Rekey().PlanAsync(issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow);
        var parameters = plan.ToParameters(false, null);

        // No ceremony, a ceremony of another kind, one for another key.
        Assert.Equal(SigningRefusalReason.CeremonyRequired, (await Assert.ThrowsAsync<SigningRefusedException>(() => NewKeyAsync(world, issuing))).Reason);
        Assert.Equal(SigningRefusalReason.CeremonyNotApproved,
            (await Assert.ThrowsAsync<SigningRefusedException>(() => NewKeyAsync(world, issuing, ceremonyId: Ceremony(world, "CreateIntermediateCA", strict, target: issuing.Id)))).Reason);
        var otherKey = Ceremony(world, RekeyCaCeremonyParameters.OperationType, strict, new RekeyCaCeremonyParameters
        {
            CaId = issuing.Id, CurrentCertificateId = issuing.CertificateId!.Value, KeyAlgorithm = "ML-DSA-65", NotAfter = plan.NotAfter, SpaceId = strict,
        });
        Assert.Contains("approved a new ML-DSA-65 key",
            (await Assert.ThrowsAsync<SigningRefusedException>(() => NewKeyAsync(world, issuing, ceremonyId: otherKey))).Message);
        Assert.Equal(SigningRefusalReason.CeremonyRequired,
            (await Assert.ThrowsAsync<SigningRefusedException>(() => world.Rekey().StageAsync(issuing.Id, parameters, null, "tester"))).Reason);

        // The key generated under one approved ceremony is not certified under another.
        var approved = Ceremony(world, RekeyCaCeremonyParameters.OperationType, strict, parameters);
        var another = Ceremony(world, RekeyCaCeremonyParameters.OperationType, strict, parameters);
        var generated = await NewKeyAsync(world, issuing, ceremonyId: approved);
        var current = world.Certificate(issuing.CertificateId);
        var rootCertificate = world.Certificate(root.CertificateId);
        var tbs = RekeyTbs(current, rootCertificate, SubjectPublicKeyInfo.GetInstance(generated.PublicKeyDer), notAfter: plan.NotAfter);
        var wrong = Refused(() => SignAs(world, root, tbs, ceremonyId: another));
        Assert.Equal(SigningRefusalReason.CeremonyNotApproved, wrong.Reason);
        Assert.Contains("generated under ceremony", wrong.Message);
        Assert.Equal(SigningRefusalReason.CeremonyNotApproved, Refused(() => SignAs(world, root, tbs)).Reason);
        await w.Signer.RetireKeyAsync(generated.Key, SigningContext.ForScope("rekey-test", SigningPurpose.Ceremony, strict, issuing.Id, approved));

        // The approved one stages the key and activates it.
        var staged = await world.Rekey().StageAsync(issuing.Id, parameters, approved, "tester");
        Assert.Equal(approved, staged.Generation.RekeyCeremonyId);
        Assert.Equal(DateTime.SpecifyKind(parameters.NotAfter, DateTimeKind.Utc), staged.Certificate.NotAfter.ToUniversalTime());
        using (var db = w.World.OpenDb())
        {
            db.KeyCeremonies.Single(c => c.Id == approved).Status = "Executed";
            db.SaveChanges();
        }
        var activated = await world.Rekey().ActivateAsync(issuing.Id, "tester");
        Assert.Equal(staged.Head.CertificateId, activated.Ca.CertificateId);
        Assert.Equal(approved.ToString("D"), Assert.Single(world.KeyOperations(), o => o.KeyOp == KeyOperationKind.Activated).Ceremony);
    }

    // ── PQC Only ───────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// In a space in PQC Only mode a re-key to a classical key is refused by the node and by the
    /// signer, and a new key certified by a classical parent is refused by both; a classical CA
    /// under a post-quantum root comes into the mode by a re-key to ML-DSA.
    /// </summary>
    [Fact]
    public async Task In_pqc_only_mode_a_rekey_to_a_classical_key_is_refused_by_the_node_and_the_signer()
    {
        await using var world = await RekeyWorld.CreateAsync(rootAlgorithm: "ML-DSA-65", rootSize: 0);
        // A classical parent too, with a classical child, made before the mode.
        var classicalRoot = await world.W.Creation.CreateRootAsync("Classical Root", "Acme", null, null, null, "US", "ECDSA", 256, 10, null, world.W.SpaceId);
        world.W.Db.ChangeTracker.Clear();
        var classicalChild = await world.W.Creation.CreateIntermediateAsync(classicalRoot, world.W.Db.Certificates.Single(c => c.CertificateId == classicalRoot.CertificateId),
            "Classical Child", "Acme", null, null, null, "US", "ECDSA", 256, 5, null, world.W.SpaceId);
        world.SetBaseUrl(classicalChild);
        var underClassical = await NewKeyAsync(world, classicalChild, "ML-DSA-65", "");
        using (var db = world.W.World.OpenDb())
        {
            db.Spaces.Single(s => s.Id == world.W.SpaceId).PqcOnlySince = DateTime.UtcNow.AddMinutes(-1);
            db.SaveChanges();
        }

        var node = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow));
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, node.Code);
        Assert.Equal(SigningRefusalReason.PqcOnly, (await Assert.ThrowsAsync<SigningRefusedException>(() => NewKeyAsync(world, world.Issuing))).Reason);

        Assert.Equal(ErrorCodes.PqcOnlyChainNotPostQuantum,
            (await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => world.Rekey().PlanAsync(classicalChild.Id, "ML-DSA-65", 0, 3, DateTime.UtcNow))).Code);
        var current = world.Certificate(classicalChild.CertificateId);
        var parent = world.Certificate(classicalRoot.CertificateId);
        Assert.Equal(SigningRefusalReason.PqcOnly,
            Refused(() => SignAs(world, classicalRoot, RekeyTbs(current, parent, SubjectPublicKeyInfo.GetInstance(underClassical.PublicKeyDer)))).Reason);

        // The classical intermediate under the ML-DSA root moves to ML-DSA.
        var staged = await world.StageAsync(world.Issuing, "ML-DSA-65", 0);
        var activated = await world.Rekey().ActivateAsync(world.Issuing.Id, "tester");
        Assert.Empty(activated.Incomplete);
        Assert.True(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(staged.Certificate)));
        Assert.Equal(staged.Head.CertificateId, world.Ca(world.Issuing.Id).CertificateId);
        SignatureVerification.VerifyCrl(world.SignCrl(world.Issuing, staged.Head.CertificateId, 2_000), KeyCodec.PublicKeyOf(staged.Certificate));
    }

    // ── Abort ──────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// A staged re-key is abandoned: the signer records it and the key signs nothing, the
    /// certificate over it is revoked, and the CA keeps its key; a new re-key may follow.
    /// </summary>
    [Fact]
    public async Task An_abandoned_rekey_leaves_a_key_that_signs_nothing_and_a_revoked_certificate()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var staged = await world.StageAsync(world.Issuing);

        var aborted = await world.Rekey().AbortAsync(world.Issuing.Id, "tester");

        Assert.Equal(CaKeyGenerationEntity.StateAbandoned, aborted.Generation.State);
        Assert.Equal(staged.Head.SerialNumber, aborted.RevokedSerial);
        Assert.Equal(world.Issuing.CertificateId, world.Ca(world.Issuing.Id).CertificateId);
        using (var db = world.W.World.OpenDb())
        {
            var head = db.Certificates.Single(c => c.CertificateId == staged.Head.CertificateId);
            Assert.True(head.Revoked);
            Assert.Equal("CessationOfOperation", head.RevocationReason);
        }
        Assert.Equal(KeyOperationKind.Abandoned, world.KeyOperations()[^1].KeyOp);
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(world.Issuing, staged.Head.CertificateId))).Reason);
        await world.LeafAsync(world.Issuing, "after-abort");
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Rekey().AbortAsync(world.Issuing.Id, "tester"))).Code);
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Rekey().ActivateAsync(world.Issuing.Id, "tester"))).Code);

        var next = await world.StageAsync(world.Issuing);
        Assert.Equal(3, next.Generation.Generation);
    }

    // ── Stopping between steps (section 2.4) ───────────────────────────────────────────────

    /// <summary>Stopped after the key was generated, before anything was written: the re-key runs again from the start.</summary>
    [Fact]
    public async Task Stopped_after_the_key_was_generated_the_rekey_runs_again()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var signer = StoppingSigner.Over(world.W.Signer, nameof(ISigningService.GenerateKeyAsync), after: true);

        await Assert.ThrowsAsync<ProcessStopped>(() => world.StageAsync(world.Issuing, signer: signer));
        Assert.DoesNotContain(world.Generations(world.Issuing.Id), g => g.Generation > 1);

        var staged = await world.StageAsync(world.Issuing);
        Assert.Equal(CaKeyGenerationEntity.StateStaged, staged.Generation.State);
        Assert.False(staged.Resumed);
    }

    /// <summary>
    /// Stopped with the generation reserved and no certificate stored (before or after the
    /// parent signed): running again abandons the reservation and begins again; aborting abandons it.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Stopped_with_the_generation_reserved_and_no_certificate_stored(bool abort)
    {
        await using var world = await RekeyWorld.CreateAsync();
        // The parent's signature is the one SignAsync under CaRekey; stopping after it leaves the
        // generation pending with its certificate signed and journaled but not stored.
        var signer = StoppingSigner.Over(world.W.Signer, nameof(ISigningService.SignAsync), after: false,
            when: args => ((SigningContext)args[3]!).Purpose == SigningPurpose.CaRekey);
        var plan = await world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow);
        await Assert.ThrowsAnyAsync<Exception>(() => world.Rekey(signer).StageAsync(world.Issuing.Id, plan.ToParameters(false, null), null, "tester"));
        // A failure (not a stop) is unwound at once; make the state a stop leaves by writing it back.
        using (var db = world.W.World.OpenDb())
        {
            var generation = db.CaKeyGenerations.Single(g => g.CertificateAuthorityId == world.Issuing.Id && g.Generation == 2);
            Assert.Equal(CaKeyGenerationEntity.StateAbandoned, generation.State);
            generation.State = CaKeyGenerationEntity.StatePending;
            db.SaveChanges();
        }

        if (abort)
        {
            var aborted = await world.Rekey().AbortAsync(world.Issuing.Id, "tester");
            Assert.Equal(CaKeyGenerationEntity.StateAbandoned, aborted.Generation.State);
            Assert.Null(aborted.RevokedSerial);
            return;
        }
        var staged = await world.Rekey().StageAsync(world.Issuing.Id, plan.ToParameters(false, null), null, "tester");
        Assert.Equal(3, staged.Generation.Generation);
        Assert.Equal(new[] { CaKeyGenerationEntity.StateActive, CaKeyGenerationEntity.StateAbandoned, CaKeyGenerationEntity.StateStaged },
            world.Generations(world.Issuing.Id).Select(g => g.State).ToArray());
    }

    /// <summary>
    /// Stopped after the certificate was stored, before the signer committed the key: running
    /// again commits it and stages; when the signer restarted in between (the pending key is
    /// gone) the generation is abandoned, its certificate revoked, and the re-key begins again.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Stopped_before_the_commit_the_rekey_is_completed_or_begun_again(bool signerRestarted)
    {
        await using var world = await RekeyWorld.CreateAsync();
        var plan = await world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow);
        var parameters = plan.ToParameters(false, null);
        var signer = StoppingSigner.Over(world.W.Signer, nameof(ISigningService.CommitKeyAsync), after: false);
        await Assert.ThrowsAsync<ProcessStopped>(() => world.Rekey(signer).StageAsync(world.Issuing.Id, parameters, null, "tester"));
        var pending = Assert.Single(world.Generations(world.Issuing.Id), g => g.State == CaKeyGenerationEntity.StatePending);
        Assert.NotNull(pending.PendingKeyRef);

        ISigningService? afterRestart = signerRestarted
            ? TestSigner.Over(world.W.World.Keystore, world.W.World.DatabaseName, world.W.World.Persistence)
            : null;
        var staged = await world.Rekey(afterRestart).StageAsync(world.Issuing.Id, parameters, null, "tester");

        if (!signerRestarted)
        {
            Assert.True(staged.Resumed);
            Assert.Equal(pending.Id, staged.Generation.Id);
            Assert.Equal(CaKeyGenerationEntity.StateStaged, staged.Generation.State);
            return;
        }
        Assert.False(staged.Resumed);
        Assert.Equal(3, staged.Generation.Generation);
        var generations = world.Generations(world.Issuing.Id);
        Assert.Equal(CaKeyGenerationEntity.StateAbandoned, generations[1].State);
        using var db = world.W.World.OpenDb();
        Assert.True(db.Certificates.Single(c => c.CertificateId == generations[1].HeadCertificateId).Revoked);
    }

    /// <summary>
    /// Stopped after the signer committed the key, before the database recorded it staged: running
    /// again finds the key committed and stages; aborting has the signer abandon it.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Stopped_after_the_commit_the_generation_is_staged_or_abandoned(bool abort)
    {
        await using var world = await RekeyWorld.CreateAsync();
        var plan = await world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 3, DateTime.UtcNow);
        var parameters = plan.ToParameters(false, null);
        var signer = StoppingSigner.Over(world.W.Signer, nameof(ISigningService.CommitKeyAsync), after: true);
        await Assert.ThrowsAsync<ProcessStopped>(() => world.Rekey(signer).StageAsync(world.Issuing.Id, parameters, null, "tester"));
        var pending = Assert.Single(world.Generations(world.Issuing.Id), g => g.State == CaKeyGenerationEntity.StatePending);
        Assert.Equal(KeyOperationKind.Committed, Assert.Single(world.KeyOperations()).KeyOp);

        if (abort)
        {
            var aborted = await world.Rekey().AbortAsync(world.Issuing.Id, "tester");
            Assert.Equal(CaKeyGenerationEntity.StateAbandoned, aborted.Generation.State);
            Assert.Equal(KeyOperationKind.Abandoned, world.KeyOperations()[^1].KeyOp);
            Assert.Equal(SigningRefusalReason.PurposeNotPermitted,
                (await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(world.Issuing, pending.HeadCertificateId))).Reason);
            return;
        }
        var staged = await world.Rekey().StageAsync(world.Issuing.Id, parameters, null, "tester");
        Assert.True(staged.Resumed);
        Assert.Equal(pending.Id, staged.Generation.Id);
        Assert.Equal(CaKeyGenerationEntity.StateStaged, staged.Generation.State);
    }

    /// <summary>
    /// Stopped after the signer activated the key, before the database recorded it: neither key
    /// issues (the earlier one is revocation-only, the new one not yet active in the database),
    /// the re-key cannot be abandoned, and reconcile completes it.
    /// </summary>
    [Fact]
    public async Task Stopped_after_the_signer_activated_the_key_reconcile_completes_it_and_nothing_issues_meanwhile()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var staged = await world.StageAsync(world.Issuing);
        var oldHead = world.Issuing.CertificateId!.Value;
        var signer = StoppingSigner.Over(world.W.Signer, nameof(ISigningService.ActivateCaKeyAsync), after: true);

        await Assert.ThrowsAsync<ProcessStopped>(() => world.Rekey(signer).ActivateAsync(world.Issuing.Id, "tester"));

        Assert.Equal(oldHead, world.Ca(world.Issuing.Id).CertificateId);
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(world.Issuing, oldHead))).Reason);
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(world.Issuing, staged.Head.CertificateId))).Reason);
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Rekey().AbortAsync(world.Issuing.Id, "tester"))).Code);
        var keys = await world.W.Signer.ListKeysAsync(SigningContext.ForCa("rekey-test", SigningPurpose.Certificate, world.Issuing.Id, world.Issuing.SpaceId));
        Assert.Equal(CaKeyGenerationEntity.StateActive, X509Find(keys, staged.Head.CertificateId).State);
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, X509Find(keys, oldHead).State);

        var reconciled = await world.Rekey().ReconcileAsync(world.Issuing.Id, "tester");

        Assert.True(reconciled.Changed);
        Assert.True(reconciled.Incomplete.Count == 0, string.Join(" | ", reconciled.Incomplete));
        Assert.Equal(staged.Head.CertificateId, world.Ca(world.Issuing.Id).CertificateId);
        var (row, _) = await world.LeafAsync(world.Issuing, "after-reconcile");
        Assert.Equal(staged.Head.CertificateId, row.IssuerCertificateId);
        Assert.False((await world.Rekey().ReconcileAsync(world.Issuing.Id, "tester")).Changed);
        // The signer recorded each change once.
        Assert.Single(world.KeyOperations(), o => o.KeyOp == KeyOperationKind.Activated);
    }

    /// <summary>Stopped after the database recorded the activation, before the new key had its helpers: reconcile issues them.</summary>
    [Fact]
    public async Task Stopped_before_the_new_key_had_its_responder_reconcile_issues_it()
    {
        await using var world = await RekeyWorld.CreateAsync();
        await world.StageAsync(world.Issuing);
        // The creation service signs through the world's signer; stop it at the first helper key.
        world.W.Db.ChangeTracker.Clear();
        var creation = new CaCreationService(world.W.Db, InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.ICrlService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.ICaServiceUrlService>.Create(),
            new CsrService(world.W.Db, new HeldKeyService(world.W.Db, new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider(), new RecordingAuditService())),
            world.W.Issuance, world.W.Config, NullLogger<CaCreationService>.Instance,
            StoppingSigner.Over(world.W.Signer, nameof(ISigningService.GenerateKeyAsync), after: false));
        var rekey = new CaRekeyService(world.W.Db, world.W.Signer, world.W.World.Keystore, new CaServiceUrlService(world.W.Db), world.Crls.AsService, creation,
            NullLogger<CaRekeyService>.Instance);

        var activation = await rekey.ActivateAsync(world.Issuing.Id, "tester");

        Assert.NotEmpty(activation.Incomplete);
        Assert.Null(world.Ca(world.Issuing.Id).OcspResponderCertificateId);
        Assert.Contains(world.Issuing.Id, await world.Rekey().CasToReconcileAsync());
        var reconciled = await world.Rekey().ReconcileAsync(world.Issuing.Id, "tester");
        Assert.True(reconciled.Changed);
        Assert.Empty(reconciled.Incomplete);
        Assert.NotNull(world.Ca(world.Issuing.Id).OcspResponderCertificateId);
        Assert.DoesNotContain(world.Issuing.Id, await world.Rekey().CasToReconcileAsync());
    }

    /// <summary>
    /// After activation, a database taken back to before it (the earlier key active again in its
    /// rows) does not give the earlier key back: a signer that starts over the same journal still
    /// refuses it for a leaf.
    /// </summary>
    [Fact]
    public async Task A_database_taken_back_does_not_give_the_replaced_key_back()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var oldHead = world.Issuing.CertificateId!.Value;
        var staged = await world.StageAsync(world.Issuing);
        await world.Rekey().ActivateAsync(world.Issuing.Id, "tester");
        await world.Journal!.DisposeAsync();

        using (var db = world.W.World.OpenDb())
        {
            var generations = db.CaKeyGenerations.Where(g => g.CertificateAuthorityId == world.Issuing.Id).ToList();
            generations.Single(g => g.Generation == 2).State = CaKeyGenerationEntity.StateStaged;
            db.SaveChanges();
            generations.Single(g => g.Generation == 1).State = CaKeyGenerationEntity.StateActive;
            db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).CertificateId = oldHead;
            db.SaveChanges();
        }
        await using var journal = new SignerJournal(() => world.Sandbox.Options(), new SignerJournalSettings(world.Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
        var restarted = TestSigner.Over(world.W.World.Keystore, world.W.World.DatabaseName, world.W.World.Persistence, journal);
        var issuer = world.Certificate(oldHead);
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(issuer));
        var tbs = TypedSigningData.Certificate(issuer.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, algorithm);

        var refused = await Assert.ThrowsAsync<SigningRefusedException>(() => restarted.SignAsync(new KeyRef(oldHead), algorithm, tbs,
            SigningContext.ForCa("rekey-test", SigningPurpose.Certificate, world.Issuing.Id, world.Issuing.SpaceId)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, refused.Reason);
        Assert.Contains("revocation-only", refused.Message);
        // The new key does not issue either until the database follows the signer.
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => restarted.SignAsync(
            new KeyRef(staged.Head.CertificateId), algorithm, TypedSigningData.Certificate(staged.Certificate.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public,
                SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(staged.Certificate))),
            SigningContext.ForCa("rekey-test", SigningPurpose.Certificate, world.Issuing.Id, world.Issuing.SpaceId)))).Reason);
    }

    /// <summary>
    /// Stopped inside the signer between its two activation records: its journal holds the earlier
    /// key revocation-only and the new key's activation not yet. A signer started over that
    /// journal lets neither key issue; the activation run again completes it, recording the new
    /// key active once and the earlier key's operation not again, and the new key then issues.
    /// </summary>
    [Fact]
    public async Task Stopped_between_the_signers_two_activation_records_neither_key_issues_and_activation_completes_it()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var oldHead = world.Issuing.CertificateId!.Value;
        var staged = await world.StageAsync(world.Issuing);
        var oldKey = world.Generations(world.Issuing.Id).Single(g => g.Generation == 1).KeyId;
        await world.Journal!.DisposeAsync();
        await using (var stopped = new SignerJournal(() => world.Sandbox.Options(), new SignerJournalSettings(world.Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance))
            await stopped.RecordKeyOperationAsync(new KeyOperationPayload(world.Issuing.Id.ToString("D"), Convert.FromHexString(oldKey), KeyOperationKind.RevocationOnly,
                JournalFormat.ToMicros(DateTimeOffset.UtcNow), Convert.FromHexString(staged.Generation.KeyId)));

        await using var journal = new SignerJournal(() => world.Sandbox.Options(), new SignerJournalSettings(world.Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
        var restarted = TestSigner.Over(world.W.World.Keystore, world.W.World.DatabaseName, world.W.World.Persistence, journal);
        Task<byte[]> SignLeaf(Guid head)
        {
            var issuer = world.Certificate(head);
            var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(issuer));
            return restarted.SignAsync(new KeyRef(head), algorithm, TypedSigningData.Certificate(issuer.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, algorithm),
                SigningContext.ForCa("rekey-test", SigningPurpose.Certificate, world.Issuing.Id, world.Issuing.SpaceId));
        }

        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => SignLeaf(oldHead))).Reason);
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(() => SignLeaf(staged.Head.CertificateId))).Reason);

        var activation = await world.Rekey(restarted).ActivateAsync(world.Issuing.Id, "tester");

        Assert.Equal(staged.Generation.KeyId, activation.Active.KeyId);
        Assert.Equal(staged.Head.CertificateId, world.Ca(world.Issuing.Id).CertificateId);
        Assert.NotEmpty(await SignLeaf(staged.Head.CertificateId));
        await Assert.ThrowsAsync<SigningRefusedException>(() => SignLeaf(oldHead));
        var operations = world.KeyOperations();
        Assert.Single(operations, o => o.KeyOp == KeyOperationKind.RevocationOnly && Convert.ToHexStringLower(o.CaKey) == oldKey);
        Assert.Single(operations, o => o.KeyOp == KeyOperationKind.Activated && Convert.ToHexStringLower(o.CaKey) == staged.Generation.KeyId);
        Assert.Null(world.Sandbox.Verify().Fault);
    }

    /// <summary>
    /// Activating a staged key is refused while the CA is out of service, in the words planning
    /// uses, and reconcile does not activate it either; once the CA issues again it activates.
    /// </summary>
    [Fact]
    public async Task A_staged_key_is_not_activated_while_the_ca_is_out_of_service()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var staged = await world.StageAsync(world.Issuing);
        var oldHead = world.Issuing.CertificateId!.Value;
        void SetEnabled(Guid caId, bool enabled)
        {
            using var db = world.W.World.OpenDb();
            db.CertificateAuthorities.Single(c => c.Id == caId).IsEnabled = enabled;
            db.SaveChanges();
        }

        SetEnabled(world.Issuing.Id, false);
        var disabled = await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().ActivateAsync(world.Issuing.Id, "tester"));
        Assert.Equal(ErrorCodes.IssuingCaDisabled, disabled.Code);
        Assert.Equal($"CA '{world.Issuing.Name}' is disabled. Enable it before its new key is activated.", disabled.Message);
        SetEnabled(world.Issuing.Id, true);

        SetEnabled(world.Root.Id, false);
        var fromAbove = await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Rekey().ActivateAsync(world.Issuing.Id, "tester"));
        Assert.Equal(ErrorCodes.IssuingCaDisabled, fromAbove.Code);
        Assert.Contains("a CA above it is disabled", fromAbove.Message);
        Assert.DoesNotContain(world.Root.Name, fromAbove.Message);
        var reconciled = await world.Rekey().ReconcileAsync(world.Issuing.Id, "tester");
        Assert.False(reconciled.Changed);
        Assert.Contains("is not issuing: a CA above it is disabled. It must issue again before its new key is activated.", reconciled.Outcome);
        Assert.Equal(oldHead, world.Ca(world.Issuing.Id).CertificateId);
        Assert.DoesNotContain(world.KeyOperations(), o => o.KeyOp == KeyOperationKind.Activated);

        SetEnabled(world.Root.Id, true);
        await world.Rekey().ActivateAsync(world.Issuing.Id, "tester");
        Assert.Equal(staged.Head.CertificateId, world.Ca(world.Issuing.Id).CertificateId);
    }

    /// <summary>
    /// A re-key reconciled while the CA is out of service issues the new key's OCSP responder
    /// alone: the timestamp signer the earlier key had is reported as not issued, and asking for
    /// it does not cost the responder.
    /// </summary>
    [Fact]
    public async Task Reconciled_while_out_of_service_the_new_key_gets_its_responder_alone()
    {
        await using var world = await RekeyWorld.CreateAsync();
        await world.StageAsync(world.Issuing);
        world.W.Db.ChangeTracker.Clear();
        var creation = new CaCreationService(world.W.Db, InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.ICrlService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.ICaServiceUrlService>.Create(),
            new CsrService(world.W.Db, new HeldKeyService(world.W.Db, new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider(), new RecordingAuditService())),
            world.W.Issuance, world.W.Config, NullLogger<CaCreationService>.Instance,
            StoppingSigner.Over(world.W.Signer, nameof(ISigningService.GenerateKeyAsync), after: false));
        var rekey = new CaRekeyService(world.W.Db, world.W.Signer, world.W.World.Keystore, new CaServiceUrlService(world.W.Db), world.Crls.AsService, creation,
            NullLogger<CaRekeyService>.Instance);
        await rekey.ActivateAsync(world.Issuing.Id, "tester");
        Assert.Null(world.Ca(world.Issuing.Id).OcspResponderCertificateId);
        using (var db = world.W.World.OpenDb())
        {
            db.CaKeyGenerations.Single(g => g.CertificateAuthorityId == world.Issuing.Id && g.Generation == 1).TsaCertificateId = Guid.NewGuid();
            db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).IsEnabled = false;
            db.SaveChanges();
            CaServiceCascadeTests.InstanceOcsp(db, true);
        }

        var reconciled = await world.Rekey().ReconcileAsync(world.Issuing.Id, "tester");

        Assert.NotNull(world.Ca(world.Issuing.Id).OcspResponderCertificateId);
        Assert.Null(world.Ca(world.Issuing.Id).TsaCertificateId);
        Assert.Contains(reconciled.Incomplete, i => i.Contains("timestamp or CMP signer was not issued: the CA is not issuing"));
        Assert.DoesNotContain(reconciled.Incomplete, i => i.Contains("OCSP responder, timestamp or CMP signer was not issued"));
    }

    /// <summary>
    /// The re-key plan's refusal for a CA in a disabled space names the space only to a caller who
    /// may see it, and says plainly when the space was deleted.
    /// </summary>
    [Fact]
    public async Task The_rekey_refusal_for_a_ca_in_a_disabled_space_names_the_space_only_to_a_reader_of_it()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Hidden Wing", Slug = "hidden-wing", IsEnabled = false };
        using (var db = world.W.World.OpenDb())
        {
            db.Spaces.Add(space);
            db.CertificateAuthorities.Single(c => c.Id == world.Issuing.Id).SpaceId = space.Id;
            db.SaveChanges();
        }
        async Task<string> RefusalAsync(Func<Guid?, bool> maySee)
            => (await Assert.ThrowsAsync<ConfigurationValidationException>(() =>
                world.Rekey().PlanAsync(world.Issuing.Id, "ECDSA", 384, 2, DateTime.UtcNow, default, maySee))).Message;

        var hidden = await RefusalAsync(_ => false);
        var shown = await RefusalAsync(_ => true);

        Assert.DoesNotContain("Hidden Wing", hidden);
        Assert.Contains("The space that holds CA", hidden);
        Assert.Contains("'Hidden Wing'", shown);
        using (var db = world.W.World.OpenDb())
        {
            var row = db.Spaces.IgnoreQueryFilters().Single(s => s.Id == space.Id);
            (row.IsEnabled, row.IsDeleted) = (true, true);
            db.SaveChanges();
        }
        var deleted = await RefusalAsync(_ => true);
        Assert.Contains("was deleted", deleted);
        Assert.DoesNotContain("Hidden Wing", deleted);
    }
}
