using System.Security;
using ModularCA.Keystore.Crypto;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Keystore;

/// <summary>
/// Rollback protection. A keystore only grows and its main passphrase never changes, so every
/// <c>.bak</c>, snapshot or earlier copy of a file still decrypts and verifies, and swapping one
/// in used to drop the CA and SSH keys added since without a word. The <c>Keystores</c> row now
/// records the entry count under the version 2 pin MAC: a file with fewer entries is refused, every
/// append records the new count, and a row from before 0.4.6 gets its count at the first load.
/// </summary>
public sealed class KeystoreRollbackTests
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

    private static string SecondaryOf(string keystore)
        => keystore == KeyRef.TrustKeystore ? SignerKeystoreFiles.TrustSecondary : SignerKeystoreFiles.CertsSecondary;

    private static int EntriesIn(string path) => KeystoreFileParser.Parse(path).Entries.Count;

    /// <summary>Appends one entry to the keystore, as a committed CA key does, and returns the file as it was before.</summary>
    private static byte[] Append(SignerTestWorld world, string keystore)
    {
        var path = world.Files!.Path(keystore);
        var before = File.ReadAllBytes(path);
        var payload = keystore == KeyRef.TrustKeystore ? world["ca-ec"].Certificate.GetEncoded() : world["ca-ec"].PrivateKeyPkcs8;
        using var db = world.OpenDb();
        KeystoreService.AppendEntries(path, world.Files.YamlPath, keystore, new[] { payload },
            PrivateKeyFactory.CreateKey(world["ca-rsa"].PrivateKeyPkcs8), db);
        return before;
    }

    [Fact]
    public void Bootstrap_rows_record_the_entry_count_and_an_append_records_the_new_one()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        foreach (var keystore in new[] { KeyRef.DefaultKeystore, KeyRef.TrustKeystore })
            Assert.Equal(EntriesIn(world.Files!.Path(keystore)), Row(world, keystore).EntryCount);

        var before = Row(world, KeyRef.TrustKeystore).EntryCount!.Value;
        Append(world, KeyRef.TrustKeystore);

        var row = Row(world, KeyRef.TrustKeystore);
        Assert.Equal(before + 1, row.EntryCount);
        Assert.Equal(KeystoreService.ComputeKeystoreRowMac(row, SignerKeystoreFiles.TrustSecondary), row.SigningCaSpkiSha256Mac);
    }

    [Theory]
    [InlineData(KeyRef.DefaultKeystore)]
    [InlineData(KeyRef.TrustKeystore)]
    public void An_older_copy_of_the_file_swapped_in_is_refused(string keystore)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var path = world.Files!.Path(keystore);
        var older = Append(world, keystore);
        // The write keeps the pre-image beside the file as .bak; it still decrypts and verifies.
        Assert.Equal(older, File.ReadAllBytes(path + ".bak"));
        File.Copy(path + ".bak", path, overwrite: true);

        var ex = Assert.Throws<SecurityException>(() => world.Restart());
        Assert.Contains("older copy", ex.Message, StringComparison.Ordinal);
        Assert.Contains($"holds {EntriesIn(path)} entries", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_append_over_an_older_copy_is_refused_and_writes_nothing()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var path = world.Files!.Path(KeyRef.TrustKeystore);
        var older = Append(world, KeyRef.TrustKeystore);
        File.WriteAllBytes(path, older);

        Assert.Throws<SecurityException>(() => Append(world, KeyRef.TrustKeystore));
        Assert.Equal(older, File.ReadAllBytes(path));
    }

    [Fact]
    public void The_count_cannot_be_lowered_or_removed_without_the_secondary()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var path = world.Files!.Path(KeyRef.TrustKeystore);
        var older = Append(world, KeyRef.TrustKeystore);
        File.WriteAllBytes(path, older);

        // Lowered to match the older file: the MAC covers the count.
        AlterRow(world, KeyRef.TrustKeystore, row => row.EntryCount--);
        Assert.Contains("SPKI pin MAC mismatch", Assert.Throws<SecurityException>(() => world.Restart()).Message, StringComparison.Ordinal);

        // Removed: a version 2 MAC without its count is refused too.
        AlterRow(world, KeyRef.TrustKeystore, row => row.EntryCount = null);
        Assert.Contains("SPKI pin MAC mismatch", Assert.Throws<SecurityException>(() => world.Restart()).Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(KeyRef.DefaultKeystore)]
    [InlineData(KeyRef.TrustKeystore)]
    public void A_row_from_before_the_count_gets_one_and_a_version_2_mac_at_its_first_load(string keystore)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        // As 0.4.5 left it: no count, a version 1 MAC over the pin alone.
        AlterRow(world, keystore, row =>
        {
            row.EntryCount = null;
            row.SigningCaSpkiSha256Mac = KeystoreService.ComputeLegacySpkiPinMac(row.SigningCaSpkiSha256!, SecondaryOf(keystore));
        });

        world = world.Restart();

        var row = Row(world, keystore);
        Assert.Equal(EntriesIn(world.Files!.Path(keystore)), row.EntryCount);
        Assert.Equal(33, row.SigningCaSpkiSha256Mac!.Length);
        Assert.Equal(KeystoreService.ComputeKeystoreRowMac(row, SecondaryOf(keystore)), row.SigningCaSpkiSha256Mac);

        // From then on an older copy is refused like on any other row.
        var path = world.Files.Path(keystore);
        Append(world, keystore);
        File.Copy(path + ".bak", path, overwrite: true);
        Assert.Throws<SecurityException>(() => world.Restart());
    }

    [Fact]
    public void A_file_ahead_of_its_row_loads_and_the_row_catches_up()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        Append(world, KeyRef.TrustKeystore);
        var count = Row(world, KeyRef.TrustKeystore).EntryCount!.Value;
        // A write that stopped after the file and before its row: the row is one behind.
        AlterRow(world, KeyRef.TrustKeystore, row =>
        {
            row.EntryCount = count - 1;
            row.SigningCaSpkiSha256Mac = KeystoreService.ComputeKeystoreRowMac(row, SignerKeystoreFiles.TrustSecondary);
        });

        world = world.Restart();

        Assert.Equal(count, Row(world, KeyRef.TrustKeystore).EntryCount);
    }

    [Fact]
    public void A_restore_refuses_a_file_older_than_the_restored_row_and_takes_the_database_and_files_of_one_archive()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var files = world.Files!;
        var archived = File.ReadAllBytes(files.Path(KeyRef.TrustKeystore));
        var archivedRow = Row(world, KeyRef.TrustKeystore);
        Append(world, KeyRef.TrustKeystore);
        var persistence = new FileKeystorePersistence(files.Directory, files.YamlPath, world.Scopes, world.Keystore);

        // The archive's file over the live database, which has moved on: refused, nothing replaced.
        var live = File.ReadAllBytes(files.Path(KeyRef.TrustKeystore));
        var ex = Assert.Throws<SecurityException>(() => persistence.ImportKeystoreFile(KeyRef.TrustKeystore, archived));
        Assert.Contains("older copy", ex.Message, StringComparison.Ordinal);
        Assert.Equal(live, File.ReadAllBytes(files.Path(KeyRef.TrustKeystore)));

        // The archive's database first, as the restore does, then its file: they agree.
        AlterRow(world, KeyRef.TrustKeystore, row =>
        {
            row.EntryCount = archivedRow.EntryCount;
            row.SigningCaSpkiSha256Mac = archivedRow.SigningCaSpkiSha256Mac;
        });
        persistence.ImportKeystoreFile(KeyRef.TrustKeystore, archived);
        Assert.Equal(archived, File.ReadAllBytes(files.Path(KeyRef.TrustKeystore)));
        world.Restart();
    }

    [Fact]
    public void The_unlocker_check_refuses_an_older_copy_and_rewrites_nothing()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var path = world.Files!.Path(KeyRef.TrustKeystore);
        var older = Append(world, KeyRef.TrustKeystore);
        var rowBefore = Row(world, KeyRef.TrustKeystore);

        using var db = world.OpenDb();
        Assert.Equal(rowBefore.SigningCaSpkiSha256, KeystoreService.VerifyKeystoreRowAndFile(db, KeyRef.TrustKeystore,
            SignerKeystoreFiles.TrustSecondary, KeystoreFileParser.Parse(path)));
        File.WriteAllBytes(path, older);
        Assert.Throws<SecurityException>(() => KeystoreService.VerifyKeystoreRowAndFile(db, KeyRef.TrustKeystore,
            SignerKeystoreFiles.TrustSecondary, KeystoreFileParser.Parse(path)));
        Assert.Equal(rowBefore.EntryCount, Row(world, KeyRef.TrustKeystore).EntryCount);
    }

    /// <summary>
    /// A seal of the row with a count below the one an append recorded (a load or append that
    /// ran beside it) leaves the row as it is; only a caller that says the file was rewritten
    /// with fewer entries lowers it.
    /// </summary>
    [Fact]
    public void Sealing_the_row_never_lowers_an_authenticated_count_unless_the_rewrite_is_deliberate()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        Append(world, KeyRef.TrustKeystore);
        var before = Row(world, KeyRef.TrustKeystore);

        using (var db = world.OpenDb())
            KeystoreService.SealRow(db, KeyRef.TrustKeystore, SignerKeystoreFiles.TrustSecondary, before.EntryCount!.Value - 1);

        var after = Row(world, KeyRef.TrustKeystore);
        Assert.Equal(before.EntryCount, after.EntryCount);
        Assert.Equal(before.SigningCaSpkiSha256Mac, after.SigningCaSpkiSha256Mac);

        using (var db = world.OpenDb())
            KeystoreService.SealRow(db, KeyRef.TrustKeystore, SignerKeystoreFiles.TrustSecondary, before.EntryCount!.Value - 1, rewrite: true);

        var lowered = Row(world, KeyRef.TrustKeystore);
        Assert.Equal(before.EntryCount - 1, lowered.EntryCount);
        Assert.Equal(KeystoreService.ComputeKeystoreRowMac(lowered, SignerKeystoreFiles.TrustSecondary), lowered.SigningCaSpkiSha256Mac);
    }
}
