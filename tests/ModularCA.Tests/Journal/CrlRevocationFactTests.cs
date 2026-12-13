using System.Security.Cryptography;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Journal;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;
using Bench = ModularCA.Tests.Journal.JournalRevocationMergeTests.Bench;

namespace ModularCA.Tests.Journal;

/// <summary>
/// A full CRL is held to the revocation facts recorded after the newest journaled full CRL, as
/// the merge would take them (<c>docs/architecture/signer-journal.md</c>, sections 9 and 16): a
/// revocation the journal recorded and the database lost is not dropped by the next full CRL.
/// What the merge would not make again (a released hold, a hold on a serial with no certificate,
/// an expired certificate, a revocation the database already holds, a retirement, a fact the
/// signer does not believe) does not hold the CRL up, and a refusal is cured by one merge and one
/// more generation, as the CRL service does it.
/// </summary>
public class CrlRevocationFactTests
{
    private static BigInteger S(long value) => BigInteger.ValueOf(value);

    private static DateTime Seconds(DateTime value) => new(value.Ticks - value.Ticks % TimeSpan.TicksPerSecond, DateTimeKind.Utc);

    private static readonly DateTime T0 = Seconds(DateTime.UtcNow.AddDays(-3));

    /// <summary>Signs a delta CRL through the signer, as the CRL service does.</summary>
    private static X509Crl SignDelta(Bench bench, long number, long baseNumber)
    {
        var at = DateTime.UtcNow;
        var generator = new X509V2CrlGenerator();
        generator.SetIssuerDN(bench.Ca.Certificate.SubjectDN);
        generator.SetThisUpdate(at);
        generator.SetNextUpdate(at.AddHours(6));
        generator.AddExtension(X509Extensions.CrlNumber, false, new DerInteger(BigInteger.ValueOf(number)));
        generator.AddExtension(X509Extensions.DeltaCrlIndicator, true, new DerInteger(BigInteger.ValueOf(baseNumber)));
        return generator.Generate(new SigningServiceSignatureFactory(bench.Signer, bench.Ca.Ref, SignatureAlgorithm.ForPublicKey(bench.Ca.PublicKey),
            SigningContext.ForCa("fact-test", SigningPurpose.Crl, bench.CaId, bench.Ca.SpaceId)));
    }

    /// <summary>A certificate the CA's key signs, with <paramref name="notAfter"/>.</summary>
    private static X509Certificate IssueReal(Bench bench, BigInteger serial, DateTime notAfter)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(serial);
        generator.SetIssuerDN(bench.Ca.Certificate.SubjectDN);
        generator.SetSubjectDN(new X509Name($"CN=real-{serial.ToString(16)}"));
        generator.SetNotBefore(notAfter.AddDays(-10));
        generator.SetNotAfter(notAfter);
        generator.SetPublicKey(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
        return generator.Generate(new SigningServiceSignatureFactory(bench.Signer, bench.Ca.Ref, SignatureAlgorithm.ForPublicKey(bench.Ca.PublicKey),
            SigningContext.ForCa("fact-test", SigningPurpose.Certificate, bench.CaId, bench.Ca.SpaceId)));
    }

    /// <summary>Marks a row revoked in the database without a fact for the journal, as a database that holds the revocation already.</summary>
    private static void RevokeInDatabase(Bench bench, CertificateEntity row, string reason, DateTime at)
    {
        using var db = bench.Db();
        db.SuppressSignerFacts = true;
        var tracked = db.Certificates.Single(c => c.CertificateId == row.CertificateId);
        tracked.Revoked = true;
        tracked.RevocationReason = reason;
        tracked.RevocationDate = at;
        db.SaveChanges();
    }

    /// <summary>
    /// What the CRL service does: the CRL from the database; when the signer refuses it for
    /// leaving out revoked serials, one merge and the CRL generated once more. Returns the CRL
    /// and what the merge did, null when it did not run.
    /// </summary>
    private static async Task<(X509Crl Crl, JournalMergeResult? Merged)> GenerateAsync(Bench bench, long number)
    {
        try
        {
            return (bench.SignCrlFromDatabase(number), null);
        }
        catch (SigningRefusedException ex) when (ex.Reason == SigningRefusalReason.CrlNotContinuous && !CrlService.IsNumberBehindJournal(ex))
        {
            var merged = await bench.Merge.MergeAsync(bench.CaId);
            Assert.NotEqual(JournalMergeState.Failed, merged.State);
            return (bench.SignCrlFromDatabase(number), merged);
        }
    }

    [Fact]
    public async Task A_full_crl_that_leaves_out_a_serial_a_later_revocation_fact_revokes_is_refused_and_one_that_lists_it_is_signed()
    {
        await using var bench = new Bench();
        bench.Row(S(0xA1));
        bench.SignCrl(1);
        // Recorded with the signer before its commit; the commit was lost.
        await bench.RevokedFact(S(0xA1), CrlReason.KeyCompromise, T0);

        var refused = Assert.Throws<SigningRefusedException>(() => bench.SignCrl(2));

        // The refusal the node answers with a merge: about left-out serials, not about the number.
        Assert.Equal(SigningRefusalReason.CrlNotContinuous, refused.Reason);
        Assert.False(CrlService.IsNumberBehindJournal(refused));
        Assert.Contains("leaves out 1 serial(s)", refused.Message, StringComparison.Ordinal);
        Assert.Contains("recorded as revoked with the signer after that CRL", refused.Message, StringComparison.Ordinal);
        Assert.Contains(": A1.", refused.Message, StringComparison.Ordinal);
        // It stands, with the fact's reason and date.
        var missing = Assert.Single((await bench.Signer.JournalMissingRevocationsAsync(bench.CaId))!.Serials);
        Assert.Equal(("A1", CrlReason.KeyCompromise, T0), (missing.Serial, missing.Reason, missing.RevokedAtUtc));
        Assert.Equal(1, Assert.Single((await bench.Signer.JournalInfoAsync())!.RefusedCrls!).MissingSerials);

        bench.SignCrl(2, (S(0xA1), CrlReason.KeyCompromise, T0));

        Assert.Empty((await bench.Signer.JournalInfoAsync())!.RefusedCrls!);
        // From that CRL on, the serial is held to as one it lists.
        var later = Assert.Throws<SigningRefusedException>(() => bench.SignCrl(3));
        Assert.Contains("that the newest CRL the signer journaled for this CA key lists", later.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task With_no_journaled_crl_yet_the_facts_alone_are_held_to()
    {
        await using var bench = new Bench();
        bench.Row(S(0xA2));
        await bench.RevokedFact(S(0xA2), CrlReason.Superseded, T0);

        var refused = Assert.Throws<SigningRefusedException>(() => bench.SignCrl(1));

        Assert.Equal(SigningRefusalReason.CrlNotContinuous, refused.Reason);
        Assert.Contains("A2", refused.Message, StringComparison.Ordinal);
        bench.SignCrl(1, (S(0xA2), CrlReason.Superseded, T0));
    }

    [Fact]
    public async Task A_released_hold_need_not_be_listed_and_a_standing_hold_on_a_certificate_must_be()
    {
        await using var bench = new Bench();
        bench.Row(S(0xB1));
        bench.Row(S(0xB2));
        bench.SignCrl(1);
        // Held and released; held and standing; held with no certificate, which the merge passes over.
        await bench.RevokedFact(S(0xB1), CrlReason.CertificateHold, T0, RevocationForm.Hold);
        await bench.ReleasedFact(S(0xB1));
        await bench.RevokedFact(S(0xB2), CrlReason.CertificateHold, T0.AddHours(1), RevocationForm.Hold);
        await bench.RevokedFact(S(0xB3), CrlReason.CertificateHold, T0.AddHours(2), RevocationForm.Hold);

        var refused = Assert.Throws<SigningRefusedException>(() => bench.SignCrl(2));

        Assert.Contains("leaves out 1 serial(s)", refused.Message, StringComparison.Ordinal);
        var missing = Assert.Single((await bench.Signer.JournalMissingRevocationsAsync(bench.CaId))!.Serials);
        Assert.Equal(("B2", CrlReason.CertificateHold), (missing.Serial, missing.Reason));
        bench.SignCrl(2, (S(0xB2), CrlReason.CertificateHold, T0.AddHours(1)));
    }

    [Fact]
    public async Task What_the_merge_would_not_make_again_does_not_hold_the_crl_up()
    {
        await using var bench = new Bench();
        // A certificate that has expired.
        var expired = IssueReal(bench, S(0xC1), DateTime.UtcNow.AddDays(-1));
        bench.Row(S(0xC1), expired.NotAfter.ToUniversalTime(), expired);
        // A serial the CA has recorded as revoked with no certificate, whose listing has run out.
        using (var db = bench.Db())
        {
            db.SuppressSignerFacts = true;
            db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
            {
                CaCertificateId = bench.CurrentCertificateId(), CertificateAuthorityId = bench.CaId, IssuerDN = bench.IssuerDn,
                SerialNumber = "C2", RevocationDate = T0, RevocationReason = "KeyCompromise", ListedUntil = DateTime.UtcNow.AddMinutes(-5),
            });
            db.SaveChanges();
        }
        // A certificate the database already holds as revoked (the CRL leaves it out for a reason of its own).
        var held = bench.Row(S(0xC3));
        RevokeInDatabase(bench, held, "KeyCompromise", T0);
        // A certificate that was retired, which is no revocation.
        bench.Row(S(0xC4));
        bench.SignCrl(1);
        await bench.RevokedFact(S(0xC1), CrlReason.Superseded, T0);
        await bench.RevokedFact(S(0xC2), CrlReason.KeyCompromise, T0);
        await bench.RevokedFact(S(0xC3), CrlReason.KeyCompromise, T0);
        await bench.RevokedFact(S(0xC4), 0, T0, RevocationForm.Retired);

        bench.SignCrl(2);

        Assert.Empty((await bench.Signer.JournalInfoAsync())!.RefusedCrls!);
    }

    [Fact]
    public async Task A_delta_crl_need_not_carry_it_and_the_next_full_crl_still_must()
    {
        await using var bench = new Bench();
        bench.Row(S(0xD1));
        bench.SignCrl(1);
        await bench.RevokedFact(S(0xD1), CrlReason.KeyCompromise, T0);

        // A delta is held to its number only; it does not end the fact's place either.
        SignDelta(bench, 2, 1);

        Assert.Throws<SigningRefusedException>(() => bench.SignCrl(3));
        bench.SignCrl(3, (S(0xD1), CrlReason.KeyCompromise, T0));
    }

    [Fact]
    public async Task After_a_restart_the_fact_is_held_to_before_and_after_the_journal_is_verified()
    {
        await using var bench = new Bench();
        bench.Row(S(0xD2));
        bench.SignCrl(1);
        await bench.RevokedFact(S(0xD2), CrlReason.KeyCompromise, T0);
        await bench.RestartAsync();

        // Read back from the files; whether or not the verification has ended, it counts.
        Assert.Throws<SigningRefusedException>(() => bench.SignCrl(2));
        // The merge's question waits for the verification, which vouches for it.
        Assert.Equal(1, (await bench.Signer.JournaledRevocationsAsync(bench.CaId, 0, 10))!.Total);
        Assert.Throws<SigningRefusedException>(() => bench.SignCrl(2));
        bench.SignCrl(2, (S(0xD2), CrlReason.KeyCompromise, T0));
    }

    [Fact]
    public async Task A_revocation_record_appended_by_someone_who_holds_only_the_files_does_not_hold_the_crl_up()
    {
        await using var bench = new Bench();
        var victim = bench.Row(S(0xF1));
        bench.SignCrl(1, (S(0x11), CrlReason.Superseded, T0));
        await bench.Journal.DisposeAsync();

        // A revocation record with no checkpoint after it, in a segment of their own: the merge never takes it, so no CRL is held to it.
        var payload = new RevocationPayload(S(0xF1).ToByteArrayUnsigned(),
            SHA256.HashData(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(bench.Ca.PublicKey).GetDerEncoded()), bench.CaId.ToString("D"), 1,
            JournalFormat.ToMicros(T0), true, RevocationForm.Revoked).Encode();
        JournalGenesisAndProgressTests.AppendSegment(bench.Sandbox, g => g, (_, _) => [(RecordType.Revocation, JournalFormat.FlagNodeAsserted, (_, _) => payload)]);
        await bench.RestartAsync();
        // Once the verification has ended (the merge's question waits for it), the record is known not to be believed.
        var answer = (await bench.Signer.JournaledRevocationsAsync(bench.CaId, 0, 10))!;
        Assert.DoesNotContain(answer.Entries, e => e.Serial == "F1");
        var merged = await bench.Merge.MergeAsync(bench.CaId);
        // The CRL's own serial, which has no certificate, is made a tombstone; the appended record is not taken.
        Assert.Equal((JournalMergeState.Done, 1), (merged.State, merged.Merged));
        Assert.False(bench.Reload(victim).Revoked);

        bench.SignCrl(2, (S(0x11), CrlReason.Superseded, T0));

        Assert.Empty((await bench.Signer.JournalInfoAsync())!.RefusedCrls!);
    }

    [Fact]
    public async Task A_revocation_the_journal_holds_and_the_database_lacks_is_made_again_by_the_merge_and_the_crl_generated_again_lists_it()
    {
        await using var bench = new Bench();
        var row = bench.Row(S(0xE1));
        Assert.True((await GenerateAsync(bench, 1)).Crl.GetRevokedCertificates() is null or { Count: 0 });
        // Two requests recorded with the signer whose commits were lost: a certificate, and a serial with no certificate.
        await bench.RevokedFact(S(0xE1), CrlReason.KeyCompromise, T0);
        await bench.RevokedFact(S(0xE2), CrlReason.CACompromise, T0.AddHours(1));

        var (crl, merged) = await GenerateAsync(bench, 2);

        Assert.Equal(2, merged!.Merged);
        Assert.Equal((true, "KeyCompromise", (DateTime?)T0), (bench.Reload(row).Revoked, bench.Reload(row).RevocationReason, bench.Reload(row).RevocationDate));
        Assert.Equal("E2", Assert.Single(bench.Tombstones()).SerialNumber);
        Assert.Equal(T0, crl.GetRevokedCertificate(S(0xE1)).RevocationDate.ToUniversalTime());
        Assert.Equal(T0.AddHours(1), crl.GetRevokedCertificate(S(0xE2)).RevocationDate.ToUniversalTime());
        Assert.Empty((await bench.Signer.JournalInfoAsync())!.RefusedCrls!);
        // The next generation needs no merge.
        Assert.Null((await GenerateAsync(bench, 3)).Merged);
    }

    /// <summary>
    /// The race of a request recorded with the signer before its commit: a CRL read from the
    /// database before the commit leaves the serial out and is refused once; by the time the merge
    /// runs, the commit has landed, so the merge makes nothing, and the CRL generated once more
    /// lists it.
    /// </summary>
    [Fact]
    public async Task A_crl_read_before_a_journaled_revocation_committed_is_refused_once_and_generated_again_after_it()
    {
        await using var bench = new Bench();
        var row = bench.Row(S(0xE3));
        bench.SignCrl(1);
        await bench.RevokedFact(S(0xE3), CrlReason.KeyCompromise, T0);

        // The CRL as read before the commit.
        Assert.Throws<SigningRefusedException>(() => bench.SignCrl(2));
        // The request commits.
        RevokeInDatabase(bench, row, "KeyCompromise", T0);
        var merged = await bench.Merge.MergeAsync(bench.CaId);
        Assert.Equal((JournalMergeState.Done, 0), (merged.State, merged.Merged));
        var crl = bench.SignCrlFromDatabase(2);

        Assert.NotNull(crl.GetRevokedCertificate(S(0xE3)));
        Assert.Empty((await bench.Signer.JournalInfoAsync())!.RefusedCrls!);
    }
}
