using System.Security;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Keystore;

/// <summary>
/// The version 2 pin MAC binds a <c>Keystores</c> row to its keystore's name and to the fields
/// that open its file (wrap salt, scrypt parameters, wrapped main passphrase). Version 1 covered
/// the pin alone, and <c>ca-certs</c>, <c>ssh-ca</c> and <c>journal</c> share a pin and a
/// secondary, so their MACs were the same bytes and a file with its row fields could be moved
/// from one keystore to another and still verify. Every writer stores version 2; a version 1 row
/// still loads and is rewritten as version 2 by the signer, which holds the secondary.
/// </summary>
public sealed class KeystorePinMacV2Tests
{
    private static KeystoreEntryEntity Row(SignerTestWorld world, string keystore)
    {
        using var db = world.OpenDb();
        return db.Keystores.Single(k => k.Name == keystore);
    }

    private static void AlterRow(SignerTestWorld world, string keystore, Action<KeystoreEntryEntity> change)
    {
        using var db = world.OpenDb();
        change(db.Keystores.Single(k => k.Name == keystore));
        db.SaveChanges();
    }

    /// <summary>Makes <c>journal.keystore</c> and its row as the signer makes them, signed by and pinned to the system signer.</summary>
    private static void MakeJournalKeystore(SignerTestWorld world)
    {
        var system = world["ca-rsa"];
        using var db = world.OpenDb();
        KeystoreService.AppendOrCreateEntries(world.Files!.Path(KeyRef.JournalKeystore), world.Files.YamlPath, KeyRef.JournalKeystore,
            new[] { world["ca-ec"].PrivateKeyPkcs8 }, PrivateKeyFactory.CreateKey(system.PrivateKeyPkcs8),
            KeystoreService.ComputeSpkiSha256Hex(system.Certificate), db);
    }

    private static string SecondaryOf(string keystore)
        => keystore == KeyRef.TrustKeystore ? SignerKeystoreFiles.TrustSecondary : SignerKeystoreFiles.CertsSecondary;

    private static void AssertSealedV2(SignerTestWorld world, string keystore)
    {
        var row = Row(world, keystore);
        Assert.NotNull(row.SigningCaSpkiSha256Mac);
        Assert.Equal(33, row.SigningCaSpkiSha256Mac!.Length);
        Assert.Equal(KeystoreService.PinMacV2Prefix, row.SigningCaSpkiSha256Mac[0]);
        Assert.Equal(KeystoreService.ComputeKeystoreRowMac(row, SecondaryOf(keystore)), row.SigningCaSpkiSha256Mac);
    }

    [Fact]
    public void Every_writer_stores_a_version_2_mac()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AssertSealedV2(world, KeyRef.DefaultKeystore);
        AssertSealedV2(world, KeyRef.TrustKeystore);

        MakeJournalKeystore(world);
        AssertSealedV2(world, KeyRef.JournalKeystore);

        using (var db = world.OpenDb())
            KeystoreService.AppendEntries(world.Files!.Path(KeyRef.TrustKeystore), world.Files.YamlPath, KeyRef.TrustKeystore,
                new[] { world["ca-ec"].Certificate.GetEncoded() }, PrivateKeyFactory.CreateKey(world["ca-rsa"].PrivateKeyPkcs8), db);
        AssertSealedV2(world, KeyRef.TrustKeystore);
    }

    [Fact]
    public void Keystores_that_share_a_pin_and_a_secondary_get_different_macs()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        MakeJournalKeystore(world);
        var certs = Row(world, KeyRef.DefaultKeystore);
        var journal = Row(world, KeyRef.JournalKeystore);

        Assert.Equal(certs.SigningCaSpkiSha256, journal.SigningCaSpkiSha256);
        Assert.Equal(
            KeystoreService.ComputeLegacySpkiPinMac(certs.SigningCaSpkiSha256!, SignerKeystoreFiles.CertsSecondary),
            KeystoreService.ComputeLegacySpkiPinMac(journal.SigningCaSpkiSha256!, SignerKeystoreFiles.CertsSecondary));
        Assert.NotEqual(certs.SigningCaSpkiSha256Mac, journal.SigningCaSpkiSha256Mac);
    }

    [Fact]
    public void A_file_moved_to_another_keystore_with_its_row_fields_is_refused()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        MakeJournalKeystore(world);
        var files = world.Files!;
        // journal.keystore over ca-certs.keystore, with everything of the journal row that opens it.
        File.Copy(files.Path(KeyRef.JournalKeystore), files.Path(KeyRef.DefaultKeystore), overwrite: true);
        var journal = Row(world, KeyRef.JournalKeystore);
        AlterRow(world, KeyRef.DefaultKeystore, row =>
        {
            row.Passblob = journal.Passblob;
            row.Salt = journal.Salt;
            row.ScryptN = journal.ScryptN;
            row.ScryptR = journal.ScryptR;
            row.ScryptP = journal.ScryptP;
            row.SigningCaSpkiSha256Mac = journal.SigningCaSpkiSha256Mac;
        });

        var ex = Assert.Throws<SecurityException>(() => world.Restart());
        Assert.Contains("SPKI pin MAC mismatch", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Wrap_fields_from_another_keystore_under_the_same_mac_are_refused_as_tampering()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        MakeJournalKeystore(world);
        var journal = Row(world, KeyRef.JournalKeystore);
        // The journal's wrapped passphrase opens under the same secondary, so this is not a
        // wrong passphrase: it is a row altered under a MAC that does not cover the change.
        AlterRow(world, KeyRef.DefaultKeystore, row =>
        {
            row.Passblob = journal.Passblob;
            row.Salt = journal.Salt;
        });

        var ex = Assert.Throws<SecurityException>(() => world.Restart());
        Assert.Contains("SPKI pin MAC mismatch", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(KeyRef.DefaultKeystore)]
    [InlineData(KeyRef.TrustKeystore)]
    public void A_version_1_row_loads_and_is_rewritten_as_version_2(string keystore)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AlterRow(world, keystore, row => row.SigningCaSpkiSha256Mac =
            KeystoreService.ComputeLegacySpkiPinMac(row.SigningCaSpkiSha256!, SecondaryOf(keystore)));
        Assert.Equal(32, Row(world, keystore).SigningCaSpkiSha256Mac!.Length);

        world = world.Restart();

        AssertSealedV2(world, keystore);
        world.Restart();
    }

    [Fact]
    public void A_version_1_row_is_rewritten_as_version_2_by_an_append()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AlterRow(world, KeyRef.TrustKeystore, row => row.SigningCaSpkiSha256Mac =
            KeystoreService.ComputeLegacySpkiPinMac(row.SigningCaSpkiSha256!, SignerKeystoreFiles.TrustSecondary));

        using (var db = world.OpenDb())
            KeystoreService.AppendEntries(world.Files!.Path(KeyRef.TrustKeystore), world.Files.YamlPath, KeyRef.TrustKeystore,
                new[] { world["ca-ec"].Certificate.GetEncoded() }, PrivateKeyFactory.CreateKey(world["ca-rsa"].PrivateKeyPkcs8), db);

        AssertSealedV2(world, KeyRef.TrustKeystore);
    }

    [Fact]
    public void The_unlocker_path_accepts_a_version_1_row_and_rewrites_nothing()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AlterRow(world, KeyRef.TrustKeystore, row => row.SigningCaSpkiSha256Mac =
            KeystoreService.ComputeLegacySpkiPinMac(row.SigningCaSpkiSha256!, SignerKeystoreFiles.TrustSecondary));
        var before = Row(world, KeyRef.TrustKeystore).SigningCaSpkiSha256Mac;

        using (var db = world.OpenDb())
            Assert.Equal(Row(world, KeyRef.TrustKeystore).SigningCaSpkiSha256,
                KeystoreService.LoadVerifiedPinnedSpki(db, KeyRef.TrustKeystore, SignerKeystoreFiles.TrustSecondary));
        Assert.Equal(before, Row(world, KeyRef.TrustKeystore).SigningCaSpkiSha256Mac);
    }

    [Theory]
    [InlineData(31, 0x02)]
    [InlineData(33, 0x03)]
    [InlineData(34, 0x02)]
    public void A_mac_of_no_known_form_is_refused(int length, byte first)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AlterRow(world, KeyRef.TrustKeystore, row =>
        {
            var mac = new byte[length];
            mac[0] = first;
            row.SigningCaSpkiSha256Mac = mac;
        });

        var ex = Assert.Throws<SecurityException>(() => world.Restart());
        Assert.Contains("form no build writes", ex.Message, StringComparison.Ordinal);
    }
}
