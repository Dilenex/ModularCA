using Microsoft.EntityFrameworkCore;
using ModularCA.Bootstrap;
using ModularCA.Database;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The move of the system key (<c>docs/plans/ca-rekey-design.md</c>, section 9.1, B1 and B2) on
/// PostgreSQL, where the designation and the promote are real transactions: keystores written
/// as setup writes them for an ECDSA P-384 system key, the move designated to an ML-DSA-65 key
/// of the same CA, then the signer started twice; and the keystore files and <c>Keystores</c>
/// rows of an archive restored on either side of the move. The signer's checks of the
/// designation and the journal's record of the change are covered over the in-memory
/// database by <c>SystemKeyRekeyTests</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Three)]
public class PostgresSystemKeyRekeyTests
{
    private const string Subject = "CN=ModularCA System Signing CA, O=ModularCA";

    private sealed record Archive(Dictionary<string, byte[]> Files, List<KeystoreEntryEntity> Rows);

    private static string Spki(TestCaMaterial ca) => KeystoreService.ComputeSpkiSha256Hex(ca.Certificate);

    private static string WriteKeystores(string connection, TestCaMaterial system, TestCaMaterial next)
    {
        var directory = Path.Combine(Path.GetTempPath(), $"mca-pg-system-key-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        File.WriteAllLines(Path.Combine(directory, "keystore.yaml"),
        [
            $"{KeyRef.DefaultKeystore}: secondary-of-ca-certs",
            $"{KeyRef.TrustKeystore}: secondary-of-ca-trust",
        ]);
        using var db = PostgresCaFixture.Open(connection);
        db.SecurityPolicies.Add(new SecurityPolicyEntity { RequireKeyCeremony = false, KeystoreScryptN = 1 << 14 });
        // A keystore file's signer is found among the CA certificates on record, by the pin.
        foreach (var (ca, serial) in new[] { (system, "01"), (next, "02") })
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = serial, IsCA = true,
                SubjectDN = ca.Certificate.SubjectDN.ToString(), Issuer = ca.Certificate.IssuerDN.ToString(),
                Pem = CertificateUtil.ConvertDerToPem(ca.Certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = ca.Certificate.GetEncoded(),
                NotBefore = ca.Certificate.NotBefore, NotAfter = ca.Certificate.NotAfter,
            });
        db.SaveChanges();
        var pin = Spki(system);
        Write(KeyRef.DefaultKeystore, "secondary-of-ca-certs", [Pkcs8(system.KeyPair.Private), Pkcs8(next.KeyPair.Private)]);
        Write(KeyRef.TrustKeystore, "secondary-of-ca-trust", [system.Certificate.GetEncoded(), next.Certificate.GetEncoded()]);
        return directory;

        void Write(string name, string secondary, IEnumerable<byte[]> entries)
        {
            var main = $"main-passphrase-of-{name}-{Guid.NewGuid():N}";
            using var service = new KeystoreService(Path.Combine(directory, name), main, secondary, system.KeyPair.Private);
            service.SetTargetScryptParams(1 << 14, 8, 1);
            foreach (var entry in entries)
                service.AddEntry(entry, secondary);
            BootstrapKeystoreWriter.WriteKeystoreFile(service, name, main, secondary, db, pin);
        }
    }

    private static byte[] Pkcs8(AsymmetricKeyParameter key) => KeyCodec.PrivateKeyInfoOf(key).GetDerEncoded();

    private static void AssertPins(string connection, string pin, string? next)
    {
        using var db = PostgresCaFixture.Open(connection);
        var rows = db.Keystores.AsNoTracking().ToList();
        Assert.NotEmpty(rows);
        foreach (var row in rows)
        {
            Assert.Equal(pin, row.SigningCaSpkiSha256, ignoreCase: true);
            Assert.Equal(next, row.NextSigningCaSpkiSha256);
            Assert.Equal(next == null ? (byte)0x02 : (byte)0x03, row.SigningCaSpkiSha256Mac![0]);
        }
    }

    private static Archive Snapshot(string connection, string directory)
    {
        using var db = PostgresCaFixture.Open(connection);
        var rows = db.Keystores.AsNoTracking().ToList();
        return new Archive(rows.ToDictionary(r => r.Name, r => File.ReadAllBytes(Path.Combine(directory, r.Name))), rows);
    }

    private static void Restore(string connection, string directory, Archive archive)
    {
        foreach (var (name, bytes) in archive.Files)
            File.WriteAllBytes(Path.Combine(directory, name), bytes);
        using var db = PostgresCaFixture.Open(connection);
        using var transaction = db.Database.BeginTransaction();
        db.Keystores.RemoveRange(db.Keystores);
        db.SaveChanges();
        db.Keystores.AddRange(archive.Rows);
        db.SaveChanges();
        transaction.Commit();
    }

    private static SignerBootstrap Start(string connection, string directory)
        => SignerBootstrap.Unlock(Path.Combine(directory, "keystore.yaml"), directory, connection, completeSystemKeyMove: true);

    /// <summary>
    /// Designated in one transaction, moved at the first start (each file re-signed, then the pin
    /// promoted in one transaction), and the second start finds nothing to do; both starts
    /// unlock every key.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task An_ecdsa_system_key_moves_to_ml_dsa_65_and_two_starts_unlock_it()
        => PostgresCaFixture.WithDatabaseAsync("modularca_systemkey", async connection =>
        {
            var system = TestCaMaterial.CreateCa(Subject, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384"));
            var next = TestCaMaterial.CreateCa(Subject, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", string.Empty));
            var directory = WriteKeystores(connection, system, next);
            var yaml = Path.Combine(directory, "keystore.yaml");
            AssertPins(connection, Spki(system), null);
            Assert.True(Start(connection, directory).Unlocked);

            await using (var db = PostgresCaFixture.Open(connection))
                Assert.Equal(NextSignerDesignation.Designated, KeystoreService.DesignateNextSigner(db, yaml, directory, Spki(system), Spki(next)));
            await using (var db = PostgresCaFixture.Open(connection))
                Assert.Equal(NextSignerDesignation.AlreadyDesignated, KeystoreService.DesignateNextSigner(db, yaml, directory, Spki(system), Spki(next)));
            AssertPins(connection, Spki(system), Spki(next));

            var first = Start(connection, directory);
            AssertPins(connection, Spki(next), null);
            // Both keys are held after the move: the earlier one still opens what it sealed.
            Assert.Equal(2, first.Certificates.GetSigners().Count);
            var second = Start(connection, directory);
            AssertPins(connection, Spki(next), null);
            Assert.True(second.Unlocked);
            await using (var db = PostgresCaFixture.Open(connection))
                Assert.Equal(NextSignerDesignation.AlreadyPromoted, KeystoreService.DesignateNextSigner(db, yaml, directory, Spki(system), Spki(next)));
        });

    /// <summary>
    /// An archive from before the designation, restored after the move, puts the ECDSA key back
    /// as the system key and nothing moves; one taken after the designation and before the
    /// restart is moved by the next start.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task Archives_from_either_side_of_the_move_start()
        => PostgresCaFixture.WithDatabaseAsync("modularca_systemkeyrestore", async connection =>
        {
            var system = TestCaMaterial.CreateCa(Subject, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384"));
            var next = TestCaMaterial.CreateCa(Subject, KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", string.Empty));
            var directory = WriteKeystores(connection, system, next);
            var yaml = Path.Combine(directory, "keystore.yaml");
            var before = Snapshot(connection, directory);
            await using (var db = PostgresCaFixture.Open(connection))
                KeystoreService.DesignateNextSigner(db, yaml, directory, Spki(system), Spki(next));
            var designated = Snapshot(connection, directory);
            Start(connection, directory);
            AssertPins(connection, Spki(next), null);

            Restore(connection, directory, before);
            Start(connection, directory);
            AssertPins(connection, Spki(system), null);

            Restore(connection, directory, designated);
            AssertPins(connection, Spki(system), Spki(next));
            Start(connection, directory);
            AssertPins(connection, Spki(next), null);
            Start(connection, directory);
            AssertPins(connection, Spki(next), null);
        });
}
