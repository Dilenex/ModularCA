using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Keystore.Signing;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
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
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Retirement of a CA key a re-key replaced (<c>docs/plans/ca-rekey-design.md</c>, section 6,
/// slice 4) over the product's services and the in-process signer with a journal: what is revoked,
/// the last CRL, the signer refusing the key for everything after (a database taken back
/// included), its OCSP responder still answering, the ceremony binding, what blocks it, PQC Only,
/// and a stop between any two steps. The product's CRL service needs PostgreSQL, so CRLs here come
/// from <see cref="SignedCrlService"/>; the product's last CRL is covered in <c>PostgresCaRekeyTests</c>.
/// </summary>
public sealed class CaKeyRetirementTests
{
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    /// <summary>An intermediate re-keyed and activated, with a leaf of its earlier key; returns the earlier head and certificate.</summary>
    private static async Task<(Guid OldHead, X509Certificate OldCertificate)> RekeyedAsync(RekeyWorld world, string algorithm = "ECDSA", int size = 384)
    {
        var oldHead = world.Issuing.CertificateId!.Value;
        await world.StageAsync(world.Issuing, algorithm, size);
        var activated = await world.Rekey().ActivateAsync(world.Issuing.Id, "tester");
        Assert.Empty(activated.Incomplete);
        return (oldHead, world.Certificate(oldHead));
    }

    private static CertificateEntity Row(RekeyWorld world, Guid id)
    {
        using var db = world.W.World.OpenDb();
        return db.Certificates.AsNoTracking().Single(c => c.CertificateId == id);
    }

    private static void SetRevocation(RekeyWorld world, Guid id, RevocationReason reason, DateTime at)
    {
        using var db = world.W.World.OpenDb();
        var row = db.Certificates.Single(c => c.CertificateId == id);
        row.Revoked = true;
        row.RevocationReason = reason.ToString();
        row.RevocationDate = at;
        db.SaveChanges();
    }

    /// <summary>The last CRL stored for the key of <paramref name="head"/>, parsed.</summary>
    private static async Task<(X509Crl Crl, CrlBlob Blob)> StoredCrlAsync(RekeyWorld world, Guid head)
    {
        var blob = await world.SignedCrls().GetLatestCrlRawAsync(head);
        Assert.NotNull(blob);
        return (new X509CrlParser().ReadCrl(blob!.Der), blob);
    }

    private static long CrlNumber(X509Crl crl)
        => DerInteger.GetInstance(Asn1Object.FromByteArray(crl.GetExtensionValue(X509Extensions.CrlNumber).GetOctets())).LongValueExact;

    private static int? Reason(X509CrlEntry entry)
    {
        var value = entry.GetExtensionValue(X509Extensions.ReasonCode);
        return value == null ? null : DerEnumerated.GetInstance(Asn1Object.FromByteArray(value.GetOctets())).IntValueExact;
    }

    private static SigningContext RetireContext(CertificateAuthorityEntity ca, Guid? ceremonyId = null)
        => SigningContext.ForScope("retire-test", SigningPurpose.Ceremony, ca.SpaceId, ca.Id, ceremonyId);

    private static Task<byte[]> SignLeafWithAsync(ISigningService signer, CertificateAuthorityEntity ca, X509Certificate issuer, Guid head)
    {
        var algorithm = SignatureAlgorithm.ForPublicKey(KeyCodec.PublicKeyOf(issuer));
        var tbs = TypedSigningData.Certificate(issuer.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, algorithm);
        return signer.SignAsync(new KeyRef(head), algorithm, tbs, SigningContext.ForCa("retire-test", SigningPurpose.Certificate, ca.Id, ca.SpaceId));
    }

    // ── The procedure ──────────────────────────────────────────────────────────────────────

    /// <summary>
    /// The earlier key of a re-keyed intermediate is retired. The dry run lists what it revokes
    /// (a valid leaf, a leaf on hold) and not what is revoked for good or its own responder. After:
    /// those leaves are revoked as superseded (the hold's date kept as the invalidity date); the
    /// timestamp signer the activation revoked as superseded is on the last CRL; the last CRL is a
    /// full CRL signed by the earlier key (its own Verify), lists every revoked certificate the key
    /// issued with no hold, and its nextUpdate covers the latest notAfter among them; the key's
    /// schedules are stopped; the generation is retired with that CRL's number. The signer refuses
    /// the key for a leaf and a CRL (even one marked final), and answers a second retirement as
    /// done without a second record; its OCSP responder still answers, revoked, for the earlier
    /// key's leaf; the service refuses a second retirement, and status changes (MCA-RES-015).
    /// </summary>
    [Fact]
    public async Task Retiring_a_replaced_key_revokes_what_it_issued_signs_its_last_crl_and_the_signer_refuses_it_after()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var issuing = world.Issuing;
        if (world.Ca(issuing.Id).TsaCertificateId == null)
            await world.W.Creation.ReissueInfrastructureCertsAsync(issuing.Id, reissueOcsp: false, reissueTsa: true);
        var oldTsa = world.Ca(issuing.Id).TsaCertificateId!.Value;
        var (valid, validCertificate) = await world.LeafAsync(issuing, "still-valid");
        var (compromised, _) = await world.LeafAsync(issuing, "compromised");
        var (held, _) = await world.LeafAsync(issuing, "on-hold");
        var heldAt = DateTime.UtcNow.AddMinutes(-5);
        SetRevocation(world, compromised.CertificateId, RevocationReason.KeyCompromise, DateTime.UtcNow.AddMinutes(-10));
        SetRevocation(world, held.CertificateId, RevocationReason.CertificateHold, heldAt);
        var (oldHead, oldCertificate) = await RekeyedAsync(world);
        var oldResponder = world.Generations(issuing.Id)[0].OcspResponderCertificateId!.Value;
        Assert.Equal(nameof(RevocationReason.Superseded), Row(world, oldTsa).RevocationReason);

        var plan = await world.Retirement().PlanRetirementAsync(issuing.Id, 1, DateTime.UtcNow);
        Assert.Empty(plan.Blocking);
        Assert.Equal(new[] { held.CertificateId, valid.CertificateId }.OrderBy(i => i), plan.StillValid.Select(c => c.CertificateId).OrderBy(i => i));
        Assert.All(plan.StillValid, c => Assert.Equal(("Leaf", nameof(RevocationReason.Superseded)), (c.Kind, c.Reason)));
        Assert.True(plan.StillValid.Single(c => c.CertificateId == held.CertificateId).OnHold);
        Assert.DoesNotContain(plan.StillValid, c => c.CertificateId == oldResponder || c.CertificateId == oldTsa || c.CertificateId == compromised.CertificateId);
        Assert.NotNull(plan.OcspResponderNotAfter);
        var own = Assert.Single(plan.OwnCertificates);
        Assert.Equal((oldHead, "OwnCertificate", nameof(RevocationReason.CessationOfOperation)), (own.CertificateId, own.Kind, own.Reason));
        Assert.False(Row(world, oldHead).Revoked);
        var parameters = plan.ToParameters();
        Assert.Equal((issuing.Id, 1, oldHead, 2), (parameters.CaId, parameters.Generation, parameters.HeadCertificateId, parameters.StillValid));

        var result = await world.Retirement().RetireKeyAsync(issuing.Id, 1, null, "tester");

        Assert.Equal(3, result.Revoked);
        Assert.Empty(result.Incomplete);
        Assert.Equal((true, nameof(RevocationReason.CessationOfOperation)), (Row(world, oldHead).Revoked, Row(world, oldHead).RevocationReason));
        Assert.False(Row(world, world.Ca(issuing.Id).CertificateId!.Value).Revoked);
        var (parentCrl, _) = await StoredCrlAsync(world, Row(world, oldHead).IssuerCertificateId!.Value);
        Assert.NotNull(parentCrl.GetRevokedCertificate(oldCertificate.SerialNumber));
        Assert.False(result.Resumed);
        Assert.Equal(CaKeyGenerationEntity.StateRetired, result.Generation.State);
        Assert.NotNull(result.Generation.RetiredAt);
        var generation = world.Generations(issuing.Id)[0];
        Assert.Equal(CaKeyGenerationEntity.StateRetired, generation.State);
        Assert.Equal(CaKeyGenerationEntity.StateActive, world.Generations(issuing.Id)[1].State);
        Assert.Equal(nameof(RevocationReason.Superseded), Row(world, valid.CertificateId).RevocationReason);
        var heldRow = Row(world, held.CertificateId);
        Assert.Equal(nameof(RevocationReason.Superseded), heldRow.RevocationReason);
        Assert.Equal(heldAt, heldRow.InvalidityDate!.Value, Second);
        Assert.Equal(nameof(RevocationReason.KeyCompromise), Row(world, compromised.CertificateId).RevocationReason);
        Assert.False(Row(world, oldResponder).Revoked);
        using (var db = world.W.World.OpenDb())
            Assert.All(db.CrlConfigurations.Where(c => c.CaCertificateId == oldHead), c => Assert.False(c.Enabled));

        // The last CRL.
        var (crl, blob) = await StoredCrlAsync(world, oldHead);
        crl.Verify(KeyCodec.PublicKeyOf(oldCertificate));
        Assert.Equal(generation.FinalCrlNumber, CrlNumber(crl));
        Assert.Equal(generation.FinalCrlNumber, blob.CrlNumber);
        Assert.Equal(generation.FinalCrlNextUpdate!.Value, blob.NextUpdate, Second);
        Assert.Null(crl.GetExtensionValue(X509Extensions.DeltaCrlIndicator));
        var entries = crl.GetRevokedCertificates().ToDictionary(e => CertificateUtil.FormatSerialNumber(e.SerialNumber));
        foreach (var (row, reason) in new[] { (valid, 4), (compromised, 1), (held, 4) })
            Assert.Equal(reason, Reason(entries[row.SerialNumber]));
        Assert.Equal(4, Reason(entries[Row(world, oldTsa).SerialNumber]));
        Assert.DoesNotContain(entries.Values, e => Reason(e) == 6);
        var latest = new[] { valid, compromised, held }.Select(r => r.NotAfter).Append(Row(world, oldTsa).NotAfter).Max();
        Assert.True(crl.NextUpdate!.Value.ToUniversalTime() >= DateTime.SpecifyKind(latest, DateTimeKind.Utc) - Second);
        Assert.Equal(crl.NextUpdate!.Value.ToUniversalTime(), plan.FinalCrlNextUpdate!.Value, Second);

        // The signer refuses the key for everything after.
        var leafRefused = await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignLeafAsync(issuing, oldHead));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, leafRefused.Reason);
        Assert.Contains("retired", leafRefused.Message);
        Assert.Throws<SigningRefusedException>(() => world.SignCrl(issuing, oldHead, generation.FinalCrlNumber!.Value + 1));
        await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignedCrls().GenerateCrlAsync(oldHead));
        await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignedCrls().GenerateFinalCrlAsync(oldHead));
        // Asked again, the signer answers that it is done and records nothing more.
        await world.W.Signer.RetireKeyAsync(new KeyRef(oldHead), RetireContext(world.Ca(issuing.Id)));
        Assert.Single(world.KeyOperations(), o => o.KeyOp == KeyOperationKind.Retired);
        Assert.Equal(KeyOperationKind.Retired, world.KeyOperations().Last().KeyOp);
        Assert.Equal((ulong)generation.FinalCrlNumber!.Value, world.KeyOperations().Last().CrlNumber);

        // Its OCSP responder still answers for what the key issued.
        var (status, response) = await world.OcspAsync(oldCertificate, validCertificate.SerialNumber);
        Assert.IsType<RevokedStatus>(status);
        Assert.True(response.Verify(KeyCodec.PublicKeyOf(world.Certificate(oldResponder))));
        // The new key is untouched.
        await world.LeafAsync(issuing, "after-retirement");

        // Its status no longer changes; a second retirement is refused.
        var revocation = new CertificateRevocationService(world.W.Db, world.W.World.Keystore, new CertificateStore(world.W.Db),
            InstanceCeremonyEndpointTests.Fake<INotificationService>.Create(), world.SignedCrls(), NullLogger<CertificateRevocationService>.Instance);
        Assert.Equal(ErrorCodes.CaKeyRetired, (await Assert.ThrowsAsync<ResourceConflictException>(() =>
            revocation.RevokeCertificateAsync(compromised.CertificateId, null, RevocationReason.Superseded, null))).Code);
        Assert.Equal(ErrorCodes.CaKeyRetired, (await Assert.ThrowsAsync<ResourceConflictException>(() =>
            revocation.UnholdCertificateAsync(held.CertificateId, null))).Code);
        Assert.Equal(ErrorCodes.CaKeyRetired, (await Assert.ThrowsAsync<ResourceConflictException>(() =>
            revocation.HoldCertificateAsync(valid.CertificateId, null))).Code);
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Retirement().RetireKeyAsync(issuing.Id, 1, null, "tester"))).Code);
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Retirement().PlanRetirementAsync(issuing.Id, 1, DateTime.UtcNow))).Code);
    }

    /// <summary>The active key and a key never replaced are not retired; neither is a CA's only key.</summary>
    [Fact]
    public async Task Only_a_revocation_only_key_is_retired()
    {
        await using var world = await RekeyWorld.CreateAsync();
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, null, "tester"))).Code);
        await RekeyedAsync(world);
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Retirement().RetireKeyAsync(world.Issuing.Id, 2, null, "tester"))).Code);
        await Assert.ThrowsAsync<ResourceNotFoundException>(() => world.Retirement().PlanRetirementAsync(world.Issuing.Id, 3, DateTime.UtcNow));
        // The signer refuses the active key as well.
        await Assert.ThrowsAsync<SigningRefusedException>(() => world.W.Signer.RetireKeyAsync(new KeyRef(world.Ca(world.Issuing.Id).CertificateId!.Value), RetireContext(world.Ca(world.Issuing.Id))));
    }

    // ── The signer's judgment ──────────────────────────────────────────────────────────────

    /// <summary>
    /// The signer retires a key only once its newest CRL is final: not before any, not after a
    /// later ordinary CRL, and a CRL asked to be final that leaves out an unexpired revoked
    /// certificate the key issued is refused.
    /// </summary>
    [Fact]
    public async Task The_signer_retires_a_key_only_after_a_complete_final_crl_that_is_its_newest()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var (revokedLeaf, revokedCertificate) = await world.LeafAsync(world.Issuing, "revoked");
        var (oldHead, _) = await RekeyedAsync(world);
        SetRevocation(world, revokedLeaf.CertificateId, RevocationReason.KeyCompromise, DateTime.UtcNow.AddMinutes(-1));
        var ca = world.Ca(world.Issuing.Id);

        var none = await Assert.ThrowsAsync<SigningRefusedException>(() => world.W.Signer.RetireKeyAsync(new KeyRef(oldHead), RetireContext(ca)));
        Assert.Equal(SigningRefusalReason.EvidenceRequired, none.Reason);

        // A CRL asked to be final that lists nothing is refused: the revoked leaf is not on it.
        var algorithm = SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(world.Certificate(oldHead))));
        var incomplete = await Assert.ThrowsAsync<SigningRefusedException>(() => world.W.Signer.SignAsync(new KeyRef(oldHead), algorithm,
            TypedSigningData.Crl(world.Certificate(oldHead).SubjectDN, algorithm), FinalCrl.Mark(SigningContext.ForCa("retire-test", SigningPurpose.Crl, ca.Id, ca.SpaceId))));
        Assert.NotNull(incomplete);

        var final = await world.SignedCrls().GenerateFinalCrlAsync(oldHead);
        var finalCrl = new X509CrlParser().ReadCrl(final.Der);
        Assert.NotNull(finalCrl.GetRevokedCertificate(revokedCertificate.SerialNumber));
        // A later ordinary CRL, listing the same, voids the finality.
        world.SignCrl(world.Issuing, oldHead, final.CrlNumber + 1, finalCrl.GetRevokedCertificates().Select(e => e.SerialNumber).ToArray());
        Assert.Equal(SigningRefusalReason.EvidenceRequired,
            (await Assert.ThrowsAsync<SigningRefusedException>(() => world.W.Signer.RetireKeyAsync(new KeyRef(oldHead), RetireContext(ca)))).Reason);

        await world.SignedCrls().GenerateFinalCrlAsync(oldHead);
        await world.W.Signer.RetireKeyAsync(new KeyRef(oldHead), RetireContext(ca));
        Assert.Equal(KeyOperationKind.Retired, world.KeyOperations().Last().KeyOp);
        await world.Journal!.DisposeAsync();
        Assert.Null(world.Sandbox.Verify().Fault);
    }

    /// <summary>
    /// A named ceremony binds the retirement: one approved for another generation, another key
    /// or another CA, or one not approved, is refused by the signer after the database steps,
    /// which stay done and are repeated; the one that matches retires the key.
    /// </summary>
    [Fact]
    public async Task A_retirement_ceremony_is_bound_to_the_ca_the_generation_and_the_key()
    {
        await using var world = await RekeyWorld.CreateAsync();
        await RekeyedAsync(world);
        var plan = await world.Retirement().PlanRetirementAsync(world.Issuing.Id, 1, DateTime.UtcNow);

        Guid Ceremony(Action<RetireCaKeyCeremonyParameters>? change = null, string status = "Approved", string operation = RetireCaKeyCeremonyParameters.OperationType)
        {
            var parameters = plan.ToParameters();
            change?.Invoke(parameters);
            var id = Guid.NewGuid();
            world.W.Db.KeyCeremonies.Add(new KeyCeremonyEntity
            {
                Id = id, OperationType = operation, Description = "retire test", Status = status, SpaceId = world.W.SpaceId,
                TargetEntityId = parameters.CaId.ToString(), RequiredApprovals = 1, CurrentApprovals = 1, ExpiresAt = DateTime.UtcNow.AddHours(1),
                ParametersJson = System.Text.Json.JsonSerializer.Serialize(parameters, SafeJsonOptions.Stored),
            });
            world.W.Db.SaveChanges();
            world.W.Db.ChangeTracker.Clear();
            return id;
        }

        foreach (var wrong in new[]
                 {
                     Ceremony(p => p.Generation = 2),
                     Ceremony(p => p.KeyId = new string('0', 64)),
                     Ceremony(p => p.HeadCertificateId = Guid.NewGuid()),
                     Ceremony(p => p.CaId = world.Root.Id),
                     Ceremony(status: "Pending"),
                     Ceremony(operation: RekeyCaCeremonyParameters.OperationType),
                 })
        {
            await Assert.ThrowsAsync<SigningRefusedException>(() => world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, wrong, "tester"));
            Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, world.Generations(world.Issuing.Id)[0].State);
        }

        var right = Ceremony();
        var result = await world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, right, "tester");
        Assert.Equal(CaKeyGenerationEntity.StateRetired, result.Generation.State);
        Assert.Equal(right, result.Generation.RetireCeremonyId);
        Assert.Equal(right.ToString("D"), world.KeyOperations().Last().Ceremony);
    }

    /// <summary>
    /// A root's earlier key is not retired while a subordinate has only a certificate it signed
    /// (MCA-CFG-035, nothing changed); once the subordinate is re-certified it is, and its links
    /// are withdrawn and revoked, the subordinate's earlier certificate is revoked for cessation of
    /// operation, and the last CRL lists them.
    /// </summary>
    [Fact]
    public async Task A_root_key_is_retired_only_after_its_subordinates_are_recertified()
    {
        await using var world = await RekeyWorld.CreateAsync();
        world.SetBaseUrl(world.Root);
        var root = world.Root;
        var oldHead = root.CertificateId!.Value;
        var issuingBefore = world.Issuing.CertificateId!.Value;
        await world.StageAsync(root, "ECDSA", 384, 10);
        await world.Rekey().ActivateAsync(root.Id, "tester");

        var plan = await world.Retirement().PlanRetirementAsync(root.Id, 1, DateTime.UtcNow);
        Assert.Contains(plan.Blocking, b => b.Contains("Rekey Issuing"));
        var blocked = await Assert.ThrowsAsync<ConfigurationValidationException>(() => world.Retirement().RetireKeyAsync(root.Id, 1, null, "tester"));
        Assert.Equal(ErrorCodes.CaKeyRetirementBlocked, blocked.Code);
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, world.Generations(root.Id)[0].State);
        Assert.False(Row(world, issuingBefore).Revoked);

        await world.Renewal().RecertifyAsync(world.Issuing.Id, null, null, "tester");
        plan = await world.Retirement().PlanRetirementAsync(root.Id, 1, DateTime.UtcNow);
        Assert.Empty(plan.Blocking);
        Assert.Contains(plan.StillValid, c => c.CertificateId == issuingBefore && c.Kind == "ChildCa" && c.Reason == nameof(RevocationReason.CessationOfOperation));
        Assert.Contains(plan.StillValid, c => c.Kind == "Link");

        var result = await world.Retirement().RetireKeyAsync(root.Id, 1, null, "tester");
        Assert.Equal(CaKeyGenerationEntity.StateRetired, result.Generation.State);
        Assert.DoesNotContain(result.Incomplete, i => i.Contains("CRL,"));
        Assert.Equal(nameof(RevocationReason.CessationOfOperation), Row(world, issuingBefore).RevocationReason);
        using (var db = world.W.World.OpenDb())
            Assert.All(db.CaCertificates.Where(h => h.CertificateAuthorityId == root.Id && h.Kind != CaCertificateEntity.KindPrimary),
                h => Assert.NotNull(h.WithdrawnAt));
        var (crl, _) = await StoredCrlAsync(world, oldHead);
        crl.Verify(KeyCodec.PublicKeyOf(world.Certificate(oldHead)));
        Assert.NotNull(crl.GetRevokedCertificate(world.Certificate(issuingBefore).SerialNumber));
        // The subordinate keeps issuing under its re-certified certificate.
        await world.LeafAsync(world.Issuing, "after-root-retirement");
    }

    // ── A database taken back, and a stop between any two steps ─────────────────────────────

    /// <summary>
    /// After retirement, a database taken back to before it (the key revocation-only, no last CRL
    /// recorded, its schedule running) does not give the key back: a signer that starts over the
    /// same journal refuses it for a leaf and a CRL, and an explicit reconcile (not the start-time
    /// pass, which looks only where a last CRL is recorded) brings the database to retired, with
    /// the last CRL's number from the stored CRL.
    /// </summary>
    [Fact]
    public async Task A_database_taken_back_does_not_give_a_retired_key_back()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var (oldHead, oldCertificate) = await RekeyedAsync(world);
        var retired = await world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, null, "tester");
        await world.Journal!.DisposeAsync();
        using (var db = world.W.World.OpenDb())
        {
            var row = db.CaKeyGenerations.Single(g => g.CertificateAuthorityId == world.Issuing.Id && g.Generation == 1);
            row.State = CaKeyGenerationEntity.StateRevocationOnly;
            row.RetiredAt = null;
            row.FinalCrlNumber = null;
            row.FinalCrlNextUpdate = null;
            foreach (var schedule in db.CrlConfigurations.Where(c => c.CaCertificateId == oldHead))
                schedule.Enabled = true;
            db.SaveChanges();
        }
        await using var journal = new SignerJournal(() => world.Sandbox.Options(), new SignerJournalSettings(world.Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
        var restarted = TestSigner.Over(world.W.World.Keystore, world.W.World.DatabaseName, world.W.World.Persistence, journal);

        var leaf = await Assert.ThrowsAsync<SigningRefusedException>(() => SignLeafWithAsync(restarted, world.Issuing, oldCertificate, oldHead));
        Assert.Contains("retired", leaf.Message);
        await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignedCrls(restarted).GenerateCrlAsync(oldHead));
        await Assert.ThrowsAsync<SigningRefusedException>(() => world.SignedCrls(restarted).GenerateFinalCrlAsync(oldHead));

        // With no last CRL recorded the start-time pass does not visit the CA; an explicit reconcile completes it.
        Assert.DoesNotContain(world.Issuing.Id, await world.Rekey(restarted).CasToReconcileAsync());
        var reconciled = await world.Retirement(restarted).ReconcileAsync(world.Issuing.Id, "tester");
        Assert.True(reconciled.Changed);
        var generation = world.Generations(world.Issuing.Id)[0];
        Assert.Equal(CaKeyGenerationEntity.StateRetired, generation.State);
        Assert.Equal(retired.FinalCrlNumber, generation.FinalCrlNumber);
        using (var db = world.W.World.OpenDb())
            Assert.All(db.CrlConfigurations.Where(c => c.CaCertificateId == oldHead), c => Assert.False(c.Enabled));
        Assert.DoesNotContain(world.Issuing.Id, await world.Rekey(restarted).CasToReconcileAsync());
    }

    /// <summary>
    /// A stop at each step: after the revocations, after the last CRL is signed, before and after
    /// the signer's retirement. Calling the retirement again (or reconcile, once the signer has
    /// retired the key) completes it; a final CRL survives a signer restart in its journal.
    /// </summary>
    [Theory]
    [InlineData("SignAsync", true)]         // the last CRL signed, the database not told
    [InlineData("RetireKeyAsync", false)]   // the last CRL recorded, the signer not asked
    [InlineData("RetireKeyAsync", true)]    // the signer retired the key, the database not told
    public async Task Stopped_at_any_step_the_retirement_is_completed(string method, bool after)
    {
        await using var world = await RekeyWorld.CreateAsync();
        var (leafRow, _) = await world.LeafAsync(world.Issuing, "stopped");
        var (oldHead, _) = await RekeyedAsync(world);
        var stopping = StoppingSigner.Over(world.W.Signer, method, after,
            method == "SignAsync" ? args => args[3] is SigningContext context && FinalCrl.IsFinal(context) : null);

        await Assert.ThrowsAsync<ProcessStopped>(() => world.Retirement(stopping).RetireKeyAsync(world.Issuing.Id, 1, null, "tester"));
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, world.Generations(world.Issuing.Id)[0].State);
        Assert.True(Row(world, leafRow.CertificateId).Revoked);

        CaKeyRetirementResult result;
        if (method == "RetireKeyAsync" && after)
        {
            Assert.Contains(world.Issuing.Id, await world.Rekey().CasToReconcileAsync());
            Assert.True((await world.Retirement().ReconcileAsync(world.Issuing.Id, "tester")).Changed);
            result = new CaKeyRetirementResult(world.Generations(world.Issuing.Id)[0], 0, null, null, true, []);
            // Called again after reconcile, it is already done.
            Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, null, "tester"))).Code);
        }
        else
        {
            if (method == "RetireKeyAsync")
            {
                // The final CRL is in the journal: a restarted signer retires the key without a new one.
                await world.Journal!.DisposeAsync();
                await using var journal = new SignerJournal(() => world.Sandbox.Options(), new SignerJournalSettings(world.Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
                var restarted = TestSigner.Over(world.W.World.Keystore, world.W.World.DatabaseName, world.W.World.Persistence, journal);
                await restarted.RetireKeyAsync(new KeyRef(oldHead), RetireContext(world.Ca(world.Issuing.Id)));
                result = await world.Retirement(restarted).RetireKeyAsync(world.Issuing.Id, 1, null, "tester");
                Assert.True(result.Resumed);
            }
            else
            {
                result = await world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, null, "tester");
                Assert.False(result.Resumed);
            }
        }

        var generation = world.Generations(world.Issuing.Id)[0];
        Assert.Equal(CaKeyGenerationEntity.StateRetired, generation.State);
        Assert.NotNull(generation.FinalCrlNumber);
        Assert.Equal(CaKeyGenerationEntity.StateRetired, result.Generation.State);
        var (crl, _) = await StoredCrlAsync(world, oldHead);
        Assert.Equal(generation.FinalCrlNumber, CrlNumber(crl));
        Assert.NotNull(crl.GetRevokedCertificate(new BigInteger(leafRow.SerialNumber, 16)));
    }

    // ── Serial-only revocation ─────────────────────────────────────────────────────────────

    /// <summary>
    /// A serial recorded as revoked without its certificate (a tombstone) goes on the current
    /// key's CRL, so a serial whose certificate an earlier key issued is refused: while that key is
    /// revocation-only, with "revoke the certificate instead"; once it is retired, with
    /// MCA-RES-015, alone and in a list (one at a time and in sets). A serial the CA holds no
    /// certificate for is still recorded.
    /// </summary>
    [Fact]
    public async Task A_serial_only_revocation_of_a_certificate_of_an_earlier_or_retired_key_is_refused()
    {
        await using var world = await RekeyWorld.CreateAsync();
        var (leaf, _) = await world.LeafAsync(world.Issuing, "earlier-key-leaf");
        await RekeyedAsync(world);
        RevokedSerialService Serials()
        {
            world.W.Db.ChangeTracker.Clear();
            return new RevokedSerialService(world.W.Db, InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), NullLogger<RevokedSerialService>.Instance);
        }
        const string note = "Reported lost by its holder.";

        var revocationOnly = await Assert.ThrowsAsync<ResourceConflictException>(() =>
            Serials().RecordTombstoneAsync(world.Issuing.Id, leaf.SerialNumber, RevocationReason.KeyCompromise, null, note, null, "tester"));
        Assert.Equal(ErrorCodes.ResourceConflict, revocationOnly.Code);
        Assert.Contains("Revoke the certificate instead", revocationOnly.Message);

        await world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, null, "tester");

        var retired = await Assert.ThrowsAsync<ResourceConflictException>(() =>
            Serials().RecordTombstoneAsync(world.Issuing.Id, leaf.SerialNumber, RevocationReason.KeyCompromise, null, note, null, "tester"));
        Assert.Equal(ErrorCodes.CaKeyRetired, retired.Code);
        Assert.Contains("retired", retired.Message);

        var unknown = "7A" + Convert.ToHexString(Guid.NewGuid().ToByteArray());
        var (outcomes, _) = await Serials().RecordTombstonesAsync(world.Issuing.Id,
            [(leaf.SerialNumber, RevocationReason.KeyCompromise), (unknown, RevocationReason.KeyCompromise)], note, null, "tester");
        Assert.Contains("retired", Assert.Single(outcomes, o => o.SerialNumber == leaf.SerialNumber).Refusal);
        Assert.NotNull(Assert.Single(outcomes, o => o.SerialNumber == unknown).Tombstone);

        var another = "7B" + Convert.ToHexString(Guid.NewGuid().ToByteArray());
        var (recorded, refused, _) = await Serials().RecordTombstonesInSetsAsync(world.Issuing.Id,
            [(leaf.SerialNumber, RevocationReason.KeyCompromise), (another, RevocationReason.KeyCompromise)], note, null, "tester");
        Assert.Equal(1, recorded);
        Assert.Contains("retired", Assert.Single(refused).Refusal);
        using var db = world.W.World.OpenDb();
        Assert.DoesNotContain(db.RevokedSerialTombstones, t => t.SerialNumber == leaf.SerialNumber);
    }

    // ── PQC Only ───────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// In PQC Only mode the classical key an ML-DSA re-key replaced still signs its last CRL and
    /// is retired: the mode holds certificate signatures, not revocation.
    /// </summary>
    [Fact]
    public async Task In_pqc_only_mode_a_classical_keys_last_crl_is_signed_and_it_is_retired()
    {
        await using var world = await RekeyWorld.CreateAsync(rootAlgorithm: "ML-DSA-65", rootSize: 0);
        var (leafRow, _) = await world.LeafAsync(world.Issuing, "classical-leaf");
        var (oldHead, oldCertificate) = await RekeyedAsync(world, "ML-DSA-65", 0);
        using (var db = world.W.World.OpenDb())
        {
            db.Spaces.Single(s => s.Id == world.W.SpaceId).PqcOnlySince = DateTime.UtcNow.AddMinutes(-1);
            db.SaveChanges();
        }
        Assert.False(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(oldCertificate)));

        var result = await world.Retirement().RetireKeyAsync(world.Issuing.Id, 1, null, "tester");

        Assert.Equal(CaKeyGenerationEntity.StateRetired, result.Generation.State);
        var (crl, _) = await StoredCrlAsync(world, oldHead);
        crl.Verify(KeyCodec.PublicKeyOf(oldCertificate));
        Assert.NotNull(crl.GetRevokedCertificate(new BigInteger(leafRow.SerialNumber, 16)));
    }
}
