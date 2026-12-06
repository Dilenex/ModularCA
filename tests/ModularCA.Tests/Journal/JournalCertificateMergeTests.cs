using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Continuity;
using ModularCA.Core.Services.Journal;
using ModularCA.Core.Services.Ocsp;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Modes;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Journal;

/// <summary>
/// The certificate half of the merge: a node whose database has lost certificates the signer
/// signed writes each back from the journal's record, verified under the CA's key, marked as
/// restored and with no escrowed key; takes what the node passed with the request only from a
/// vouched record and only where its row exists; and composes with the revocation half in
/// either order.
/// </summary>
public class JournalCertificateMergeTests
{
    /// <summary>A node's database, a signer with its journal, and both halves of the merge.</summary>
    private sealed class Bench : IAsyncDisposable
    {
        /// <summary>The node's database and the signer's keys.</summary>
        public SignerTestWorld World { get; } = SignerTestWorld.Create();
        /// <summary>The journal's directory and keys.</summary>
        public JournalSandbox Sandbox { get; } = new();
        /// <summary>The audit rows written.</summary>
        public RecordingAuditService Audit { get; } = new();
        /// <summary>The instance's mode; <see cref="Reopen"/> takes a new one into account.</summary>
        public FixedModeGate Mode { get; set; } = new(InstanceMode.Full);
        /// <summary>The merge state of the node process.</summary>
        public JournalMergeState State { get; private set; } = new();
        public SignerJournal Journal { get; private set; } = null!;
        public ISigningService Signer { get; private set; } = null!;
        public JournalCertificateMerge Certificates { get; private set; } = null!;
        public JournalRevocationMerge Merge { get; private set; } = null!;
        public JournalRevocationMerge RevocationsAlone { get; private set; } = null!;
        public IServiceScopeFactory Scopes { get; }
        public int IndividualAuditLimit { get; set; } = JournalCertificateMerge.DefaultIndividualAuditLimit;
        public SignerTestKey Ca => World["ca-ec"];
        public Guid CaId => Ca.CaId!.Value;
        public Guid CaCertificateId { get; }

        /// <summary>Seeds the world and opens the signer over a new journal.</summary>
        public Bench()
        {
            var services = new ServiceCollection();
            services.AddScoped(_ => World.OpenDb());
            services.AddSingleton<IAuditService>(Audit);
            Scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
            using (var db = World.OpenDb())
                CaCertificateId = db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == CaId).CertificateId!.Value;
            Open();
        }

        /// <summary>Opens the signer over the journal, and a node over the signer.</summary>
        private void Open()
        {
            Journal = new SignerJournal(() => Sandbox.Options(), new SignerJournalSettings(Sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
            Signer = TestSigner.Over(World.Keystore, World.DatabaseName, World.Persistence, Journal);
            Reopen();
        }

        /// <summary>A node that has just started: a new merge state and new merges over the same signer.</summary>
        public void Reopen()
        {
            State = new JournalMergeState();
            Certificates = new JournalCertificateMerge(Scopes, Signer, State, Mode, NullLogger<JournalCertificateMerge>.Instance)
            {
                SettleTime = TimeSpan.Zero,
                IndividualAuditLimit = IndividualAuditLimit,
            };
            Merge = new JournalRevocationMerge(Scopes, Signer, State, Mode, NullLogger<JournalRevocationMerge>.Instance, Certificates);
            RevocationsAlone = new JournalRevocationMerge(Scopes, Signer, State, Mode, NullLogger<JournalRevocationMerge>.Instance);
        }

        /// <summary>Stops the signer in order (its last checkpoint vouches for what it wrote) and starts another over the same journal.</summary>
        public async Task RestartAsync()
        {
            await Journal.DisposeAsync();
            Open();
        }

        /// <summary>A new context over the node's database.</summary>
        public ModularCADbContext Db() => World.OpenDb();

        /// <summary>Issues a certificate through the signer, as issuance does, with what the node passes with the request.</summary>
        public X509Certificate Issue(long serial, IssuanceOrigin? origin = null, AsymmetricKeyParameter? subjectKey = null, string? dns = null, DateTime? notAfter = null)
        {
            var generator = Leaf(serial, subjectKey, dns, notAfter);
            var context = SigningContext.ForCa("merge-test", SigningPurpose.Certificate, CaId, Ca.SpaceId) with { Issuance = origin };
            return generator.Generate(new SigningServiceSignatureFactory(Signer, Ca.Ref, SignatureAlgorithm.ForPublicKey(Ca.PublicKey), context));
        }

        /// <summary>A leaf certificate under the CA, ready to be signed.</summary>
        public X509V3CertificateGenerator Leaf(long serial, AsymmetricKeyParameter? subjectKey = null, string? dns = null, DateTime? notAfter = null, X509Name? issuer = null)
        {
            var generator = new X509V3CertificateGenerator();
            generator.SetSerialNumber(BigInteger.ValueOf(serial));
            generator.SetIssuerDN(issuer ?? Ca.Certificate.SubjectDN);
            generator.SetSubjectDN(new X509Name($"CN=leaf-{serial:x}"));
            var end = notAfter ?? DateTime.UtcNow.AddDays(30);
            generator.SetNotBefore(end.AddDays(-60));
            generator.SetNotAfter(end);
            generator.SetPublicKey(subjectKey ?? KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
            generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
            if (dns != null)
                generator.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, dns)));
            return generator;
        }

        /// <summary>The certificate rows under this CA with <paramref name="serial"/>.</summary>
        public List<CertificateEntity> Rows(long serial)
        {
            using var db = Db();
            var forms = CertificateUtil.SerialForms(CertificateUtil.FormatSerialNumber(BigInteger.ValueOf(serial))).ToList();
            return db.Certificates.AsNoTracking().Where(c => forms.Contains(c.SerialNumber)).ToList();
        }

        /// <summary>A row as issuance leaves it, for a certificate the database still holds.</summary>
        public CertificateEntity Keep(X509Certificate certificate)
        {
            using var db = Db();
            var row = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
                SubjectDN = certificate.SubjectDN.ToString(), Issuer = Ca.Certificate.SubjectDN.ToString(), IssuerCertificateId = CaCertificateId,
                Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = certificate.GetEncoded(),
                NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
            };
            db.Certificates.Add(row);
            db.SaveChanges();
            return row;
        }

        public byte[] CaKeyHash => SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(Ca.PublicKey).GetDerEncoded());

        /// <summary>A revocation the node records with the signer.</summary>
        public Task<ulong> RevokedFact(long serial, int reason, DateTime at, ulong form = RevocationForm.Revoked)
            => Signer.RecordFactAsync(RecordType.Revocation,
                new RevocationPayload(BigInteger.ValueOf(serial).ToByteArrayUnsigned(), CaKeyHash, CaId.ToString("D"), (ulong)reason, JournalFormat.ToMicros(at), true, form).Encode(),
                new SigningContext("node", SigningPurpose.JournalFact, null, null));

        /// <summary>The details of the audit rows of <paramref name="action"/>.</summary>
        public List<JsonElement> Audits(string action)
            => Audit.Entries.Where(e => e.Action == action).Select(e => JsonSerializer.SerializeToElement(e.Details)).ToList();

        /// <summary>The continuity events of certificates restored.</summary>
        public List<InstanceContinuityEventEntity> Notices()
        {
            using var db = Db();
            return db.InstanceContinuityEvents.AsNoTracking().Where(e => e.Kind == ContinuityEventKind.CertificatesRestoredFromJournal).ToList();
        }

        /// <summary>Stops the signer and removes the journal.</summary>
        public async ValueTask DisposeAsync()
        {
            await Journal.DisposeAsync();
            Sandbox.Dispose();
        }
    }

    /// <summary><paramref name="value"/> to the second.</summary>
    private static DateTime Seconds(DateTime value) => new(value.Ticks - value.Ticks % TimeSpan.TicksPerSecond, DateTimeKind.Utc);

    private static readonly DateTime T0 = Seconds(DateTime.UtcNow.AddDays(-2));

    /// <summary>
    /// Appends to the journal, as someone holding its files could, a segment of certificate
    /// records; with <paramref name="vouched"/> it ends with a checkpoint signed by the journal's
    /// own checkpoint key, so the records are believed as the signer's own.
    /// </summary>
    private static void AppendCertificates(Bench bench, bool vouched, params CertificatePayload[] records)
    {
        JournalGenesisAndProgressTests.AppendSegment(bench.Sandbox, g => g, (_, _) =>
        {
            var list = records.Select(r => (RecordType.Certificate, (byte)0, (Func<ulong, byte[], byte[]>)((_, _) => r.Encode()))).ToList();
            if (vouched)
                list.Add((RecordType.Checkpoint, 0, (seq, prev) => new CheckpointPayload(JournalSignatures.KeyHash(bench.Sandbox.CheckpointKey.PublicKey),
                    bench.Sandbox.CheckpointKey.Algorithm, bench.Sandbox.CheckpointKey.Sign(JournalSignatures.CheckpointMessage(bench.Sandbox.InstanceId, seq, prev))).Encode()));
            return list;
        });
    }

    /// <summary>A certificate record for <paramref name="certificate"/> as the signer writes one, claiming CA certificate <paramref name="caCertificate"/>.</summary>
    private static CertificatePayload Record(Bench bench, X509Certificate certificate, X509Certificate caCertificate, BigInteger? indexSerial = null,
        Answers? answers = null, Belongs? belongs = null)
        => new(bench.CaId.ToString("D"),
            SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(caCertificate)).GetDerEncoded()),
            SHA256.HashData(caCertificate.GetEncoded()),
            new SigningContextInfo("Certificate"), "0.0.0-test",
            certificate.CertificateStructure.TbsCertificate.GetDerEncoded(), certificate.GetSignature(),
            (indexSerial ?? certificate.SerialNumber).ToByteArrayUnsigned(),
            JournalFormat.ToMicros(certificate.NotBefore.ToUniversalTime()), JournalFormat.ToMicros(certificate.NotAfter.ToUniversalTime()),
            SHA256.HashData(certificate.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded()), false,
            Answers: answers, Belongs: belongs);

    /// <summary>Signs a certificate with a private key directly, past the signer and its journal.</summary>
    private static X509Certificate SignDirectly(X509V3CertificateGenerator generator, AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey)
        => generator.Generate(new Asn1SignatureFactory(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(publicKey), privateKey, new SecureRandom()));

    /// <summary>Adds a certificate profile and returns its identifier.</summary>
    private static Guid SeedProfile(Bench bench)
    {
        using var db = bench.Db();
        var profile = new CertProfileEntity { Id = Guid.NewGuid(), Name = $"profile-{Guid.NewGuid():N}", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        db.CertProfiles.Add(profile);
        db.SaveChanges();
        return profile.Id;
    }

    /// <summary>A lost certificate comes back byte for byte, marked as restored, audited, noticed and told to the signer.</summary>
    [Fact]
    public async Task A_certificate_the_database_lost_is_written_back_verified_marked_and_reported()
    {
        await using var bench = new Bench();
        var kept = bench.Issue(0x101);
        bench.Keep(kept);
        var lost = bench.Issue(0x102);
        await bench.RestartAsync();

        var result = await bench.Certificates.MergeAsync(bench.CaId);

        Assert.Equal((JournalMergeState.Done, 1, 0, 0), (result.State, result.Restored, result.Refused, result.Unlinked));
        Assert.Single(bench.Rows(0x101));
        var row = Assert.Single(bench.Rows(0x102));
        // The very certificate the signer signed, byte for byte, under the CA's current certificate.
        Assert.Equal(lost.GetEncoded(), row.RawCertificate);
        Assert.Equal(bench.CaCertificateId, row.IssuerCertificateId);
        Assert.Equal(lost.SubjectDN.ToString(), row.SubjectDN);
        Assert.False(row.Revoked);
        Assert.NotNull(row.JournalRestoredAt);
        Assert.NotNull(row.JournalRestoredSeq);
        Assert.Contains(JournalCertificateMerge.NoEscrowNote, row.JournalRestoreNote!, StringComparison.Ordinal);
        Assert.False(row.HasExportablePrivateKey());
        Assert.Null(row.EncryptedPrivateKey);

        var audit = Assert.Single(bench.Audits(AuditActionType.CertificateRestoredFromJournal));
        Assert.Equal(row.SerialNumber, audit.GetProperty("SerialNumber").GetString());
        Assert.False(audit.GetProperty("EscrowedKeyRestored").GetBoolean());
        Assert.True(audit.GetProperty("Vouched").GetBoolean());
        var summary = Assert.Single(bench.Audits(AuditActionType.JournalCertificateMergeCompleted));
        Assert.Equal(1, summary.GetProperty("Restored").GetInt32());
        Assert.Equal(row.JournalRestoredSeq, (long)summary.GetProperty("FirstSeq").GetUInt64());

        var notice = Assert.Single(bench.Notices());
        var message = InstanceContinuity.MessageFor(notice);
        Assert.Contains("1 certificate(s) were restored from the signer's journal for CA signer-test-ec", message, StringComparison.Ordinal);
        Assert.Contains("No escrowed private key", message, StringComparison.Ordinal);
        Assert.True(bench.State.RecordedEvent(notice.Id));

        // The signer is told, by a fact the node queues with the save.
        using (var db = bench.Db())
        {
            var fact = Assert.Single(db.SignerFacts.AsNoTracking().Where(f => f.Type == RecordType.CertificatesRestored).ToList());
            var payload = CertificatesRestoredPayload.Decode(fact.Payload);
            Assert.Equal((bench.CaId.ToString("D"), 1UL, (ulong)row.JournalRestoredSeq!.Value, (ulong)row.JournalRestoredSeq!.Value),
                (payload.Ca, payload.Count, payload.FirstSeq, payload.LastSeq));
            Assert.Equal(payload.Encode(), NodeFacts.Normalize(RecordType.CertificatesRestored, fact.Payload));
            // How far the CA's certificates were compared is kept with the database.
            var ca = db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == bench.CaId);
            Assert.Equal(row.JournalRestoredSeq, ca.JournalCertificatesThroughSeq);
            Assert.Equal(64, ca.JournalCertificatesThroughHash!.Length);
        }
        var status = bench.State.CertificatesOf(bench.CaId)!;
        Assert.Equal((JournalMergeState.Done, 1), (status.State, status.Restored));
    }

    /// <summary>The merge is idempotent, whatever the stored mark says.</summary>
    [Fact]
    public async Task A_record_from_before_this_start_waits_the_short_time_and_one_written_since_waits_the_long_one()
    {
        await using var bench = new Bench();
        bench.Issue(0x1A1);
        await bench.RestartAsync();
        JournalCertificateMerge Node(TimeSpan beforeStart, DateTime startedAt) =>
            new(bench.Scopes, bench.Signer, new JournalMergeState(), bench.Mode, NullLogger<JournalCertificateMerge>.Instance)
            {
                SettleTimeBeforeStart = beforeStart,
                StartedAtUtc = startedAt,
            };

        // Seconds old and from before this start: inside the short time it waits, and is looked at again.
        var waiting = await Node(TimeSpan.FromMinutes(5), DateTime.UtcNow.AddMinutes(1)).MergeAsync(bench.CaId);
        Assert.Equal((JournalMergeState.Waiting, 0), (waiting.State, waiting.Restored));
        Assert.Empty(bench.Rows(0x1A1));

        // Written since this start: the long time holds, whatever the short one is, and it is left to the next start.
        var since = await Node(TimeSpan.Zero, DateTime.UtcNow.AddHours(-1)).MergeAsync(bench.CaId);
        Assert.Equal((JournalMergeState.Done, 0), (since.State, since.Restored));
        Assert.Empty(bench.Rows(0x1A1));

        // From before this start and past the short time: written back, though far younger than the long time.
        var restored = await Node(TimeSpan.Zero, DateTime.UtcNow.AddMinutes(1)).MergeAsync(bench.CaId);
        Assert.Equal((JournalMergeState.Done, 1), (restored.State, restored.Restored));
        Assert.Single(bench.Rows(0x1A1));
    }

    [Fact]
    public async Task A_second_pass_and_a_new_start_change_nothing_and_a_mark_taken_back_compares_again_without_writing_twice()
    {
        await using var bench = new Bench();
        bench.Issue(0x111);
        bench.Issue(0x112);
        await bench.RestartAsync();
        Assert.Equal(2, (await bench.Certificates.MergeAsync(bench.CaId)).Restored);

        Assert.Equal(0, (await bench.Certificates.MergeAsync(bench.CaId)).Restored);
        await bench.RestartAsync();
        Assert.Equal(0, (await bench.Merge.MergeAsync(bench.CaId)).Merged);
        Assert.Equal((JournalMergeState.Done, 0), (bench.State.CertificatesOf(bench.CaId)!.State, bench.State.CertificatesOf(bench.CaId)!.Restored));

        // The mark goes back (the database was restored to before it): everything is compared again, and nothing is written twice.
        using (var db = bench.Db())
        {
            var ca = db.CertificateAuthorities.Single(c => c.Id == bench.CaId);
            ca.JournalCertificatesThroughSeq = null;
            ca.JournalCertificatesThroughHash = null;
            db.SaveChanges();
        }
        Assert.Equal(0, (await bench.Certificates.MergeAsync(bench.CaId)).Restored);
        // A mark from another journal is not one this journal holds: it starts from the beginning.
        using (var db = bench.Db())
        {
            var ca = db.CertificateAuthorities.Single(c => c.Id == bench.CaId);
            ca.JournalCertificatesThroughSeq = 3;
            ca.JournalCertificatesThroughHash = new string('e', 64);
            db.SaveChanges();
        }
        Assert.Equal(0, (await bench.Certificates.MergeAsync(bench.CaId)).Restored);
        Assert.Single(bench.Rows(0x111));
        Assert.Single(bench.Rows(0x112));
        Assert.Single(bench.Notices());
        Assert.Equal(2, bench.Audits(AuditActionType.CertificateRestoredFromJournal).Count);
    }

    /// <summary>A tampered record is refused, and reported once.</summary>
    [Fact]
    public async Task A_record_that_does_not_verify_or_whose_index_names_another_serial_is_refused()
    {
        await using var bench = new Bench();
        // Signed by another CA's key while claiming this CA's certificate.
        var other = bench.World["ca-rsa"];
        var otherKey = PrivateKeyFactory.CreateKey(other.PrivateKeyPkcs8);
        var forged = SignDirectly(bench.Leaf(0x121), otherKey, other.PublicKey);
        // Genuinely signed by this CA, with the record's index naming another serial.
        var caKey = PrivateKeyFactory.CreateKey(bench.Ca.PrivateKeyPkcs8);
        var genuine = SignDirectly(bench.Leaf(0x122), caKey, bench.Ca.PublicKey);
        await bench.Journal.DisposeAsync();
        AppendCertificates(bench, vouched: true,
            Record(bench, forged, bench.Ca.Certificate),
            Record(bench, genuine, bench.Ca.Certificate, indexSerial: BigInteger.ValueOf(0x123)));
        await bench.RestartAsync();

        var result = await bench.Certificates.MergeAsync(bench.CaId);

        Assert.Equal((0, 2), (result.Restored, result.Refused));
        Assert.Empty(bench.Rows(0x121));
        Assert.Empty(bench.Rows(0x122));
        Assert.Empty(bench.Rows(0x123));
        Assert.Empty(bench.Notices());
        var summary = Assert.Single(bench.Audits(AuditActionType.JournalCertificateMergeCompleted));
        var reasons = summary.GetProperty("Refused").EnumerateArray().Select(r => r.GetProperty("Reason").GetString()!).ToList();
        Assert.Contains(reasons, r => r.Contains("does not verify", StringComparison.Ordinal));
        Assert.Contains(reasons, r => r.Contains("record's index names", StringComparison.Ordinal));
        // Refused once: the mark is past them, and the next pass does not report them again.
        Assert.Equal(0, (await bench.Certificates.MergeAsync(bench.CaId)).Refused);
    }

    /// <summary>A certificate signed by an earlier key of the CA verifies under that key's certificate.</summary>
    [Fact]
    public async Task A_certificate_under_an_earlier_key_generation_is_restored_under_that_generations_certificate_with_its_profile()
    {
        await using var bench = new Bench();
        var profileId = SeedProfile(bench);
        // The CA's earlier key generation: another key under the same name, in the CA's certificate history.
        var oldPair = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var subject = bench.Ca.Certificate.SubjectDN;
        var oldGenerator = new X509V3CertificateGenerator();
        oldGenerator.SetSerialNumber(BigInteger.ValueOf(0x7001));
        oldGenerator.SetIssuerDN(subject);
        oldGenerator.SetSubjectDN(subject);
        oldGenerator.SetNotBefore(DateTime.UtcNow.AddYears(-2));
        oldGenerator.SetNotAfter(DateTime.UtcNow.AddYears(3));
        oldGenerator.SetPublicKey(oldPair.Public);
        oldGenerator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        var oldCa = SignDirectly(oldGenerator, oldPair.Private, oldPair.Public);
        var oldRowId = Guid.NewGuid();
        using (var db = bench.Db())
        {
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = oldRowId, SerialNumber = CertificateUtil.FormatSerialNumber(oldCa.SerialNumber), SubjectDN = subject.ToString(),
                Issuer = subject.ToString(), IsCA = true, Pem = CertificateUtil.ConvertDerToPem(oldCa.GetEncoded(), "CERTIFICATE"), RawCertificate = oldCa.GetEncoded(),
                NotBefore = oldCa.NotBefore.ToUniversalTime(), NotAfter = oldCa.NotAfter.ToUniversalTime(),
            });
            db.CaCertificates.Add(new CaCertificateEntity
            {
                CertificateAuthorityId = bench.CaId, CertificateId = oldRowId, Kind = CaCertificateEntity.KindPrimary,
                KeyId = Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(oldPair.Public).GetDerEncoded())),
                ActivatedAt = DateTime.UtcNow.AddYears(-2), SupersededAt = DateTime.UtcNow.AddDays(-10),
            });
            db.SaveChanges();
        }
        var underOld = SignDirectly(bench.Leaf(0x131), oldPair.Private, oldPair.Public);
        await bench.Journal.DisposeAsync();
        AppendCertificates(bench, vouched: true, Record(bench, underOld, oldCa, belongs: new Belongs(Profile: profileId.ToString("D"))));
        await bench.RestartAsync();

        var result = await bench.Certificates.MergeAsync(bench.CaId);

        Assert.Equal(1, result.Restored);
        var row = Assert.Single(bench.Rows(0x131));
        Assert.Equal(oldRowId, row.IssuerCertificateId);
        Assert.Equal(profileId, row.CertProfileId);
        Assert.Contains($"certificate profile {profileId:D}", row.JournalRestoreNote!, StringComparison.Ordinal);
        var audit = Assert.Single(bench.Audits(AuditActionType.CertificateRestoredFromJournal));
        Assert.False(audit.GetProperty("IssuedUnderCurrentCertificate").GetBoolean());
    }

    /// <summary>
    /// A certificate of an earlier key generation comes back with the revocation the journal holds
    /// for it under that key: here a hold, which the revocation half passes over for a serial with
    /// no row, so only the certificate half can give it.
    /// </summary>
    [Fact]
    public async Task A_certificate_under_an_earlier_key_takes_the_revocation_the_journal_holds_under_that_key()
    {
        await using var bench = new Bench();
        var oldPair = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var subject = bench.Ca.Certificate.SubjectDN;
        var oldGenerator = new X509V3CertificateGenerator();
        oldGenerator.SetSerialNumber(BigInteger.ValueOf(0x7002));
        oldGenerator.SetIssuerDN(subject);
        oldGenerator.SetSubjectDN(subject);
        oldGenerator.SetNotBefore(DateTime.UtcNow.AddYears(-2));
        oldGenerator.SetNotAfter(DateTime.UtcNow.AddYears(3));
        oldGenerator.SetPublicKey(oldPair.Public);
        oldGenerator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        var oldCa = SignDirectly(oldGenerator, oldPair.Private, oldPair.Public);
        var oldKeyHash = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(oldPair.Public).GetDerEncoded());
        var oldRowId = Guid.NewGuid();
        using (var db = bench.Db())
        {
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = oldRowId, SerialNumber = CertificateUtil.FormatSerialNumber(oldCa.SerialNumber), SubjectDN = subject.ToString(),
                Issuer = subject.ToString(), IsCA = true, Pem = CertificateUtil.ConvertDerToPem(oldCa.GetEncoded(), "CERTIFICATE"), RawCertificate = oldCa.GetEncoded(),
                NotBefore = oldCa.NotBefore.ToUniversalTime(), NotAfter = oldCa.NotAfter.ToUniversalTime(),
            });
            db.CaCertificates.Add(new CaCertificateEntity
            {
                CertificateAuthorityId = bench.CaId, CertificateId = oldRowId, Kind = CaCertificateEntity.KindPrimary,
                KeyId = Convert.ToHexStringLower(oldKeyHash), ActivatedAt = DateTime.UtcNow.AddYears(-2), SupersededAt = DateTime.UtcNow.AddDays(-10),
            });
            db.SaveChanges();
        }
        var underOld = SignDirectly(bench.Leaf(0x132), oldPair.Private, oldPair.Public);
        await bench.Journal.DisposeAsync();
        AppendCertificates(bench, vouched: true, Record(bench, underOld, oldCa));
        await bench.RestartAsync();
        // The hold was placed after the certificate was issued, and filed under the key that issued it.
        await bench.Signer.RecordFactAsync(RecordType.Revocation,
            new RevocationPayload(BigInteger.ValueOf(0x132).ToByteArrayUnsigned(), oldKeyHash, bench.CaId.ToString("D"), (ulong)CrlReason.CertificateHold,
                JournalFormat.ToMicros(T0), true, RevocationForm.Hold).Encode(),
            new SigningContext("node", SigningPurpose.JournalFact, null, null));

        var result = await bench.Merge.MergeAsync(bench.CaId);

        Assert.Equal(JournalMergeState.Done, result.State);
        var row = Assert.Single(bench.Rows(0x132));
        Assert.Equal(oldRowId, row.IssuerCertificateId);
        Assert.Equal((true, "CertificateHold", (DateTime?)T0), (row.Revoked, row.RevocationReason, row.RevocationDate));
        Assert.Contains("the revocation the signer's journal holds", row.JournalRestoreNote!, StringComparison.Ordinal);
    }

    /// <summary>From an unvouched record only the certificate is taken.</summary>
    [Fact]
    public async Task A_record_the_journal_does_not_vouch_for_restores_the_certificate_bare()
    {
        await using var bench = new Bench();
        var profileId = SeedProfile(bench);
        var subjectPair = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        Guid requestId;
        using (var db = bench.Db())
        {
            var request = new CertRequestEntity { Status = "Pending", Subject = "CN=leaf-141", SubjectPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(subjectPair.Public).GetDerEncoded() };
            db.CertificateRequests.Add(request);
            db.SaveChanges();
            requestId = request.Id;
        }
        var caKey = PrivateKeyFactory.CreateKey(bench.Ca.PrivateKeyPkcs8);
        var certificate = SignDirectly(bench.Leaf(0x141, subjectPair.Public), caKey, bench.Ca.PublicKey);
        await bench.Journal.DisposeAsync();
        AppendCertificates(bench, vouched: false, Record(bench, certificate, bench.Ca.Certificate,
            answers: new Answers(AnswersKind.PendingRequest, requestId.ToString("D")), belongs: new Belongs(Profile: profileId.ToString("D"))));
        Assert.Null(bench.Sandbox.Verify().Fault);
        await bench.RestartAsync();

        var listed = Assert.Single((await bench.Signer.JournaledCertificatesAsync(bench.CaId, new SignerJournaledCertificatesQuery()))!.Entries);
        Assert.False(listed.Vouched);

        var result = await bench.Certificates.MergeAsync(bench.CaId);

        // The signer does not pass on what an unvouched record says it answered or belongs to: nothing to link, nothing left unlinked.
        Assert.Null(listed.AnswersKind);
        Assert.Null(listed.Profile);
        Assert.Equal((1, 0), (result.Restored, result.Unlinked));
        var row = Assert.Single(bench.Rows(0x141));
        Assert.Null(row.CertProfileId);
        Assert.Contains("not vouched for", row.JournalRestoreNote!, StringComparison.Ordinal);
        using var check = bench.Db();
        var untouched = check.CertificateRequests.AsNoTracking().Single(r => r.Id == requestId);
        Assert.Equal(("Pending", (Guid?)null), (untouched.Status, untouched.IssuedCertificateId));
        Assert.False(Assert.Single(bench.Audits(AuditActionType.CertificateRestoredFromJournal)).GetProperty("Vouched").GetBoolean());
    }

    /// <summary>A tombstone becomes the restored row's revocation.</summary>
    [Fact]
    public async Task A_serial_recorded_as_revoked_with_no_certificate_becomes_the_restored_certificates_revocation()
    {
        await using var bench = new Bench();
        bench.Issue(0x151);
        await bench.RestartAsync();
        using (var db = bench.Db())
        {
            db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
            {
                CaCertificateId = bench.CaCertificateId, CertificateAuthorityId = bench.CaId, IssuerDN = bench.Ca.Certificate.SubjectDN.ToString(),
                SerialNumber = CertificateUtil.FormatSerialNumber(BigInteger.ValueOf(0x151)), RevocationDate = T0,
                RevocationReason = nameof(RevocationReason.KeyCompromise), ListedUntil = DateTime.UtcNow.AddYears(1), Note = "recorded by hand",
            });
            db.SuppressSignerFacts = true;
            db.SaveChanges();
        }

        await bench.Merge.MergeAsync(bench.CaId);

        var row = Assert.Single(bench.Rows(0x151));
        Assert.True(row.Revoked);
        Assert.Equal(nameof(RevocationReason.KeyCompromise), row.RevocationReason);
        Assert.Equal(T0, row.RevocationDate);
        using var check = bench.Db();
        Assert.Empty(check.RevokedSerialTombstones.AsNoTracking().ToList());
        Assert.Contains("revoked with no certificate", row.JournalRestoreNote!, StringComparison.Ordinal);
    }

    /// <summary>Revocations then certificates, or certificates then revocations: the same rows, revoked, and no tombstone.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_two_halves_end_in_the_same_state_in_either_order(bool revocationsFirst)
    {
        await using var bench = new Bench();
        bench.Issue(0x161);
        bench.Issue(0x162);
        await bench.RevokedFact(0x161, CrlReason.KeyCompromise, T0);
        await bench.RevokedFact(0x162, CrlReason.CertificateHold, T0.AddHours(1), RevocationForm.Hold);
        await bench.RestartAsync();

        if (revocationsFirst)
        {
            // The revocation half alone: a tombstone for the revoked serial, nothing for the hold (a tombstone cannot be released).
            await bench.RevocationsAlone.MergeAsync(bench.CaId);
            using (var db = bench.Db())
                Assert.Single(db.RevokedSerialTombstones.AsNoTracking().ToList());
            await bench.Certificates.MergeAsync(bench.CaId);
        }
        else
            await bench.Merge.MergeAsync(bench.CaId);
        // And the other order again, as the next start would.
        bench.Reopen();
        await bench.Merge.MergeAsync(bench.CaId);

        var revoked = Assert.Single(bench.Rows(0x161));
        Assert.Equal((true, nameof(RevocationReason.KeyCompromise), (DateTime?)T0), (revoked.Revoked, revoked.RevocationReason, revoked.RevocationDate));
        var held = Assert.Single(bench.Rows(0x162));
        Assert.Equal((true, nameof(RevocationReason.CertificateHold), (DateTime?)T0.AddHours(1)), (held.Revoked, held.RevocationReason, held.RevocationDate));
        using var check = bench.Db();
        Assert.Empty(check.RevokedSerialTombstones.AsNoTracking().ToList());
    }

    /// <summary>Requests and orders are linked only when it is clearly the same issuance; gone rows are passed over.</summary>
    [Fact]
    public async Task What_a_vouched_record_names_is_linked_only_where_its_row_exists_and_only_when_safe()
    {
        await using var bench = new Bench();
        var keyOfPending = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        Guid pendingId, rejectedId, orderId, accountId = Guid.NewGuid();
        using (var db = bench.Db())
        {
            var pending = new CertRequestEntity { Status = "Approved", Subject = "CN=leaf-171", SubjectPublicKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(keyOfPending.Public).GetDerEncoded() };
            var rejected = new CertRequestEntity { Status = "Rejected", Subject = "CN=leaf-172" };
            var order = new AcmeOrderEntity { AccountId = accountId, Status = "Processing", IdentifiersJson = "[{\"Type\":\"dns\",\"Value\":\"host.example\"}]", ExpiresAt = DateTime.UtcNow.AddHours(4) };
            db.CertificateRequests.AddRange(pending, rejected);
            db.AcmeOrders.Add(order);
            db.SaveChanges();
            (pendingId, rejectedId, orderId) = (pending.Id, rejected.Id, order.Id);
        }
        IssuanceOrigin Answering(ulong kind, Guid id, string? profile = null, string? owner = null)
            => new(Answers: new IssuanceAnswers(kind, id.ToString("D")),
                Belongs: new IssuanceBelongs(Profile: profile, OwnerKind: owner == null ? null : OwnerKind.User, Owner: owner));
        bench.Issue(0x171, Answering(AnswersKind.PendingRequest, pendingId), keyOfPending.Public);
        bench.Issue(0x172, Answering(AnswersKind.PendingRequest, rejectedId));
        bench.Issue(0x173, Answering(AnswersKind.AcmeOrder, orderId), dns: "host.example");
        // The profile, the owner and the request it names are gone.
        bench.Issue(0x174, Answering(AnswersKind.PendingRequest, Guid.NewGuid(), Guid.NewGuid().ToString("D"), Guid.NewGuid().ToString("D")));
        bench.Issue(0x175, new IssuanceOrigin(Answers: new IssuanceAnswers(AnswersKind.EnrollmentTransaction, "scep-transaction-1")));
        await bench.RestartAsync();

        var result = await bench.Certificates.MergeAsync(bench.CaId);

        Assert.Equal((5, 2), (result.Restored, result.Unlinked));
        using var db2 = bench.Db();
        var linked = db2.CertificateRequests.AsNoTracking().Single(r => r.Id == pendingId);
        Assert.Equal(("Issued", Assert.Single(bench.Rows(0x171)).CertificateId), (linked.Status, linked.IssuedCertificateId!.Value));
        var left = db2.CertificateRequests.AsNoTracking().Single(r => r.Id == rejectedId);
        Assert.Equal(("Rejected", (Guid?)null), (left.Status, left.IssuedCertificateId));
        Assert.Contains("is Rejected", Assert.Single(bench.Rows(0x172)).JournalRestoreNote!, StringComparison.Ordinal);
        var valid = db2.AcmeOrders.AsNoTracking().Single(o => o.Id == orderId);
        Assert.Equal((nameof(AcmeOrderStatus.Valid), Assert.Single(bench.Rows(0x173)).CertificateId), (valid.Status, valid.CertificateId!.Value));
        var bare = Assert.Single(bench.Rows(0x174));
        Assert.Null(bare.CertProfileId);
        Assert.Contains("is not in the database", bare.JournalRestoreNote!, StringComparison.Ordinal);
        Assert.Contains("SCEP or CMP", Assert.Single(bench.Rows(0x175)).JournalRestoreNote!, StringComparison.Ordinal);
        var summary = Assert.Single(bench.Audits(AuditActionType.JournalCertificateMergeCompleted));
        Assert.Equal(2, summary.GetProperty("Unlinked").GetArrayLength());
    }

    /// <summary>The signer call pages after a named record and returns bodies only by sequence.</summary>
    [Fact]
    public async Task The_signer_lists_a_cas_records_in_pages_after_a_named_record_and_returns_bodies_only_when_asked()
    {
        await using var bench = new Bench();
        for (var i = 0; i < 25; i++)
            bench.Issue(0x200 + i);
        // Another CA's certificate is not in this CA's list.
        var other = bench.World["ca-rsa"];
        new X509V3CertificateGenerator().Let(g =>
        {
            g.SetSerialNumber(BigInteger.ValueOf(0x300));
            g.SetIssuerDN(other.Certificate.SubjectDN);
            g.SetSubjectDN(new X509Name("CN=other"));
            g.SetNotBefore(DateTime.UtcNow.AddDays(-1));
            g.SetNotAfter(DateTime.UtcNow.AddDays(10));
            g.SetPublicKey(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
            return g.Generate(new SigningServiceSignatureFactory(bench.Signer, other.Ref, SignatureAlgorithm.ForPublicKey(other.PublicKey),
                SigningContext.ForCa("merge-test", SigningPurpose.Certificate, other.CaId!.Value, other.SpaceId)));
        });
        await bench.RestartAsync();

        var seen = new List<SignerJournaledCertificate>();
        var page = (await bench.Signer.JournaledCertificatesAsync(bench.CaId, new SignerJournaledCertificatesQuery(Take: 10)))!;
        Assert.Equal((true, true, 15), (page.Complete, page.Anchored, page.Remaining));
        while (true)
        {
            Assert.All(page.Entries, e => { Assert.Null(e.Tbs); Assert.Null(e.Signature); Assert.True(e.Vouched); });
            seen.AddRange(page.Entries);
            if (page.Remaining == 0)
                break;
            var last = page.Entries[^1];
            page = (await bench.Signer.JournaledCertificatesAsync(bench.CaId, new SignerJournaledCertificatesQuery(last.Seq, last.RecordHash, 10)))!;
            Assert.True(page.Anchored);
        }
        Assert.Equal(Enumerable.Range(0, 25).Select(i => CertificateUtil.FormatSerialNumber(BigInteger.ValueOf(0x200 + i))), seen.Select(e => e.Serial));
        Assert.Equal(seen.Select(e => e.Seq).Order(), seen.Select(e => e.Seq));

        // A record named by a hash this journal does not hold: not anchored, nothing listed.
        var stranger = (await bench.Signer.JournaledCertificatesAsync(bench.CaId, new SignerJournaledCertificatesQuery(seen[3].Seq, new string('0', 64), 10)))!;
        Assert.Equal((false, 0), (stranger.Anchored, stranger.Entries.Count));

        // Bodies by sequence, no more than a hundred at once, and a sequence of another CA's record is not returned.
        var asked = seen.Take(3).Select(e => e.Seq).ToList();
        var bodies = (await bench.Signer.JournaledCertificatesAsync(bench.CaId, new SignerJournaledCertificatesQuery(Bodies: true, Seqs: asked)))!;
        Assert.Equal(asked, bodies.Entries.Select(e => e.Seq));
        Assert.All(bodies.Entries, e =>
        {
            var tbs = TbsCertificateStructure.GetInstance(e.Tbs);
            var rebuilt = new X509CertificateParser().ReadCertificate(new Org.BouncyCastle.Asn1.DerSequence(tbs, tbs.Signature, new Org.BouncyCastle.Asn1.DerBitString(e.Signature)).GetDerEncoded());
            Assert.Equal(e.Serial, CertificateUtil.FormatSerialNumber(rebuilt.SerialNumber));
            rebuilt.Verify(bench.Ca.PublicKey);
        });
        var many = (await bench.Signer.JournaledCertificatesAsync(bench.CaId,
            new SignerJournaledCertificatesQuery(Bodies: true, Seqs: seen.Select(e => e.Seq).Concat(Enumerable.Range(1, 500).Select(i => (ulong)i)).ToList())))!;
        Assert.InRange(many.Entries.Count, 1, SignerJournaledCertificatesQuery.MaxBodies);
        Assert.All(many.Entries, e => Assert.Contains(e.Seq, seen.Select(x => x.Seq)));
        Assert.Empty((await bench.Signer.JournaledCertificatesAsync(Guid.NewGuid(), new SignerJournaledCertificatesQuery()))!.Entries);
    }

    /// <summary>Above the limit for records of their own, each save has one batch record.</summary>
    [Fact]
    public async Task Above_the_limit_each_save_is_audited_once()
    {
        await using var bench = new Bench { IndividualAuditLimit = 2 };
        bench.Reopen();
        for (var i = 0; i < 5; i++)
            bench.Issue(0x400 + i);
        await bench.RestartAsync();

        Assert.Equal(5, (await bench.Certificates.MergeAsync(bench.CaId)).Restored);

        Assert.Empty(bench.Audits(AuditActionType.CertificateRestoredFromJournal));
        var batch = Assert.Single(bench.Audits(AuditActionType.CertificatesRestoredFromJournalBatch));
        Assert.Equal(5, batch.GetProperty("Count").GetInt32());
        Assert.Equal(JournalRevocationMerge.AuditFormBatch, Assert.Single(bench.Audits(AuditActionType.JournalCertificateMergeCompleted)).GetProperty("AuditForm").GetString());
    }

    /// <summary>DR mode counts and writes nothing.</summary>
    [Fact]
    public async Task In_dr_mode_the_missing_certificates_are_counted_and_written_once_the_mode_changes()
    {
        await using var bench = new Bench();
        bench.Issue(0x501);
        await bench.RestartAsync();
        bench.Mode = new FixedModeGate(InstanceMode.DisasterRecovery);
        bench.Reopen();

        var waiting = await bench.Certificates.MergeAsync(bench.CaId);

        Assert.Equal((JournalMergeState.Pending, 0, 1), (waiting.State, waiting.Restored, waiting.Pending));
        Assert.Empty(bench.Rows(0x501));
        using (var db = bench.Db())
            Assert.Null(db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == bench.CaId).JournalCertificatesThroughSeq);

        bench.Mode = new FixedModeGate(InstanceMode.Full);
        bench.Reopen();
        Assert.Equal(1, (await bench.Certificates.MergeAsync(bench.CaId)).Restored);
        Assert.Single(bench.Rows(0x501));
    }

    /// <summary>OCSP answers a restored serial as good, not as never issued.</summary>
    [Fact]
    public async Task A_restored_serial_is_answered_by_ocsp_as_the_certificate_it_is_not_as_never_issued()
    {
        await using var bench = new Bench();
        var lost = bench.Issue(0x601);
        await bench.RestartAsync();

        async Task<object?> StatusAsync()
        {
            using var db = bench.Db();
            var responder = new OcspResponderService(db, bench.World.Keystore, NullLogger<OcspResponderService>.Instance,
                new StubSecurityPolicyService(new SecurityPolicyEntity { AllowCaDirectSigning = true }), bench.Signer);
#pragma warning disable CS0618 // The responder uses the same CertificateID overload.
            var request = new OcspReqGenerator().Let(g => { g.AddRequest(new CertificateID(CertificateID.HashSha1, bench.Ca.Certificate, lost.SerialNumber)); return g.Generate().GetEncoded(); });
#pragma warning restore CS0618
            var response = new OcspResp(await responder.ProcessOcspRequestAsync(request, "signer-test-ec", new OcspProcessingResult()));
            Assert.Equal(OcspRespStatus.Successful, response.Status);
            return Assert.Single(((BasicOcspResp)response.GetResponseObject()).Responses).GetCertStatus();
        }

        // Before: the answer for a serial the CA never issued, certificateHold at 1970.
        var before = Assert.IsType<RevokedStatus>(await StatusAsync());
        Assert.Equal((CrlReason.CertificateHold, 1970), (before.RevocationReason, before.RevocationTime.ToUniversalTime().Year));

        await bench.Merge.MergeAsync(bench.CaId);

        Assert.Equal(CertificateStatus.Good, await StatusAsync());
    }
}

/// <summary>A small helper for building a value from an object in one expression.</summary>
internal static class LetExtension
{
    /// <summary>Calls <paramref name="f"/> with <paramref name="value"/> and returns what it returns.</summary>
    public static TResult Let<T, TResult>(this T value, Func<T, TResult> f) => f(value);
}
