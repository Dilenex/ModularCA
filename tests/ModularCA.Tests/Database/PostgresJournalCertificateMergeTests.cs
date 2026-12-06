using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services.Continuity;
using ModularCA.Core.Services.Journal;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Journal;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The certificate half of the merge on PostgreSQL: rows the database lost are written back in
/// a transaction behind the CA's advisory lock, two nodes merging at once write each certificate
/// once, a tombstone becomes the restored row's revocation, how far the CA was compared is stored
/// past the CA row's concurrency token, and a record too young to be told from a save under way
/// waits. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresJournalCertificateMergeTests
{
    /// <summary>Young records wait; two nodes at once write each lost certificate once; a tombstone becomes its revocation; the mark leaves the CA row alone.</summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task Lost_certificates_come_back_once_whoever_merges_and_a_tombstone_becomes_their_revocation()
        => PostgresCaFixture.WithDatabaseAsync("modularca_jcert", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            Guid? spaceId;
            await using (var seed = PostgresCaFixture.Open(connection))
            {
                ca = await PostgresCaFixture.SeedCaAsync(seed, "journal-certs");
                spaceId = (await seed.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.CaId)).SpaceId;
            }
            using var sandbox = new JournalSandbox();
            var audit = new RecordingAuditService();
            var services = new ServiceCollection();
            services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
            services.AddSingleton<IAuditService>(audit);
            var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
            var keystore = new TestKeystore(ca.Material.AsSigner());
            await using var journal = new SignerJournal(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);
            var signer = new InProcessSigningService(keystore, scopes, new DatabaseSignerAuditSink(scopes),
                new InMemorySignerKeyPersistence(), NullLogger<InProcessSigningService>.Instance, journal: journal);

            X509Certificate Issue(long serial)
            {
                var generator = new X509V3CertificateGenerator();
                generator.SetSerialNumber(BigInteger.ValueOf(serial));
                generator.SetIssuerDN(ca.Material.Certificate.SubjectDN);
                generator.SetSubjectDN(new X509Name($"CN=pg-leaf-{serial:x}"));
                generator.SetNotBefore(DateTime.UtcNow.AddDays(-1));
                generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
                generator.SetPublicKey(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
                generator.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
                return generator.Generate(new SigningServiceSignatureFactory(signer, new KeyRef(ca.CaCertificateId), SignatureAlgorithm.ForPublicKey(ca.Material.KeyPair.Public),
                    SigningContext.ForCa("pg-merge-test", SigningPurpose.Certificate, ca.CaId, spaceId)));
            }

            // Thirty certificates signed; the database kept ten of them.
            var issued = Enumerable.Range(0, 30).Select(i => Issue(0x1000 + i)).ToList();
            await using (var db = PostgresCaFixture.Open(connection))
            {
                foreach (var certificate in issued.Take(10))
                    db.Certificates.Add(new CertificateEntity
                    {
                        CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
                        SubjectDN = certificate.SubjectDN.ToString(), Issuer = ca.Material.SubjectDn, IssuerCertificateId = ca.CaCertificateId,
                        Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = certificate.GetEncoded(),
                        NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
                    });
                // One lost serial an administrator recorded as revoked with no certificate.
                db.RevokedSerialTombstones.Add(new RevokedSerialTombstoneEntity
                {
                    CaCertificateId = ca.CaCertificateId, CertificateAuthorityId = ca.CaId, IssuerDN = ca.Material.SubjectDn,
                    SerialNumber = CertificateUtil.FormatSerialNumber(issued[20].SerialNumber), RevocationDate = DateTime.UtcNow.AddHours(-1),
                    RevocationReason = nameof(RevocationReason.Superseded), ListedUntil = DateTime.UtcNow.AddYears(1), Note = "recorded by hand",
                });
                db.SuppressSignerFacts = true;
                await db.SaveChangesAsync();
            }

            // A node that has just started, with the records only minutes old: it waits and writes nothing.
            var young = new JournalCertificateMerge(scopes, signer, new JournalMergeState(), FullInstanceModeGate.Instance, NullLogger<JournalCertificateMerge>.Instance);
            var waited = await young.MergeAsync(ca.CaId);
            Assert.Equal((JournalMergeState.Waiting, 0), (waited.State, waited.Restored));
            await using (var db = PostgresCaFixture.Open(connection))
            {
                Assert.Equal(11, await db.Certificates.CountAsync());
                Assert.Null((await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.CaId)).JournalCertificatesThroughSeq);
            }

            // Two nodes merge at the same moment, each with its own state and lock: each certificate is written once.
            JournalCertificateMerge Node() => new(scopes, signer, new JournalMergeState(), FullInstanceModeGate.Instance, NullLogger<JournalCertificateMerge>.Instance)
            {
                SettleTime = TimeSpan.Zero,
            };
            var results = await Task.WhenAll(Node().MergeAsync(ca.CaId), Node().MergeAsync(ca.CaId));
            Assert.Equal(20, results.Sum(r => r.Restored));

            await using (var db = PostgresCaFixture.Open(connection))
            {
                var rows = await db.Certificates.AsNoTracking().Where(c => !c.IsCA).ToListAsync();
                Assert.Equal(30, rows.Count);
                Assert.Equal(30, rows.Select(r => r.SerialNumber).Distinct().Count());
                var restored = rows.Where(r => r.JournalRestoredAt != null).OrderBy(r => r.SerialNumber).ToList();
                Assert.Equal(issued.Skip(10).Select(c => c.GetEncoded()), restored.Select(r => r.RawCertificate));
                Assert.All(restored, r => Assert.Equal(ca.CaCertificateId, r.IssuerCertificateId));
                var revoked = Assert.Single(restored, r => r.Revoked);
                Assert.Equal((CertificateUtil.FormatSerialNumber(issued[20].SerialNumber), nameof(RevocationReason.Superseded)), (revoked.SerialNumber, revoked.RevocationReason));
                Assert.Empty(await db.RevokedSerialTombstones.AsNoTracking().ToListAsync());

                var caRow = await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.CaId);
                Assert.Equal(restored.Max(r => r.JournalRestoredSeq), caRow.JournalCertificatesThroughSeq);
                Assert.Equal(64, caRow.JournalCertificatesThroughHash!.Length);
                Assert.NotEmpty(await db.SignerFacts.AsNoTracking().Where(f => f.Type == RecordType.CertificatesRestored).ToListAsync());
                Assert.NotEmpty(await db.InstanceContinuityEvents.AsNoTracking().Where(e => e.Kind == ContinuityEventKind.CertificatesRestoredFromJournal).ToListAsync());
            }
            Assert.Equal(20, audit.Entries.Count(e => e.Action == AuditActionType.CertificateRestoredFromJournal));

            // Another start: nothing more, and an edit of the CA row meanwhile is not undone by the stored mark.
            await using (var db = PostgresCaFixture.Open(connection))
            {
                var caRow = await db.CertificateAuthorities.SingleAsync(c => c.Id == ca.CaId);
                caRow.UserCeremonyRequiredApprovals = 2;
                await db.SaveChangesAsync();
            }
            Assert.Equal(0, (await Node().MergeAsync(ca.CaId)).Restored);
            await using (var db = PostgresCaFixture.Open(connection))
                Assert.Equal(2, (await db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Id == ca.CaId)).UserCeremonyRequiredApprovals);
        });
}
