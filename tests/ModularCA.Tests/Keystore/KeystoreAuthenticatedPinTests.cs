using System.Security;
using ModularCA.Keystore.Config;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Keystore;

/// <summary>
/// Every keystore needs an authenticated pin: its <c>Keystores</c> row must carry the pinned
/// signer and that pin's MAC. The allowances older rows used to get are gone: a row with no pin
/// verified a keystore against any CA in the database, and a pin with no MAC was accepted with a
/// warning. Such a row is refused with a message that names the backfill, the backfill is the
/// only place the search over every CA still runs and it writes nothing without the secondary
/// passphrase, and a restore refuses a pin it cannot authenticate unless told otherwise.
/// </summary>
public sealed class KeystoreAuthenticatedPinTests
{
    private static void AlterRow(SignerTestWorld world, string keystore, Action<ModularCA.Shared.Entities.KeystoreEntryEntity> change)
    {
        using var db = world.OpenDb();
        change(db.Keystores.Single(k => k.Name == keystore));
        db.SaveChanges();
    }

    private static (string? Pin, byte[]? Mac) RowOf(SignerTestWorld world, string keystore)
    {
        using var db = world.OpenDb();
        var row = db.Keystores.Single(k => k.Name == keystore);
        return (row.SigningCaSpkiSha256, row.SigningCaSpkiSha256Mac);
    }

    public static TheoryData<string, string> Removals => new()
    {
        { KeyRef.DefaultKeystore, "mac" },
        { KeyRef.DefaultKeystore, "pin" },
        { KeyRef.TrustKeystore, "mac" },
        { KeyRef.TrustKeystore, "pin" },
    };

    [Theory]
    [MemberData(nameof(Removals))]
    public void An_unlock_refuses_a_row_without_its_pin_or_mac_and_names_the_backfill(string keystore, string removed)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AlterRow(world, keystore, row =>
        {
            row.SigningCaSpkiSha256Mac = null;
            if (removed == "pin") row.SigningCaSpkiSha256 = null;
        });

        var ex = Assert.Throws<SecurityException>(() => world.Restart());
        Assert.Contains(keystore, ex.Message, StringComparison.Ordinal);
        Assert.Contains(KeystoreService.BackfillCommand, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void An_append_refuses_a_row_without_its_mac_and_writes_nothing()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var files = world.Files!;
        var path = files.Path(KeyRef.TrustKeystore);
        var before = File.ReadAllBytes(path);
        AlterRow(world, KeyRef.TrustKeystore, row => row.SigningCaSpkiSha256Mac = null);

        using var db = world.OpenDb();
        Assert.Throws<SecurityException>(() => KeystoreService.AppendEntries(path, files.YamlPath, KeyRef.TrustKeystore,
            new[] { world["ca-ec"].Certificate.GetEncoded() }, PrivateKeyFactory.CreateKey(world["ca-rsa"].PrivateKeyPkcs8), db));
        Assert.Equal(before, File.ReadAllBytes(path));
    }

    [Fact]
    public void The_backfill_refuses_to_run_without_a_secondary_passphrase_resolver()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        using var db = world.OpenDb();
        Assert.Throws<ArgumentNullException>(() => KeystoreService.BackfillPinnedSpki(db, world.Files!.Directory, persist: true, null!));
    }

    [Fact]
    public void The_backfill_writes_nothing_for_a_row_whose_secondary_cannot_be_resolved()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AlterRow(world, KeyRef.TrustKeystore, row => { row.SigningCaSpkiSha256 = null; row.SigningCaSpkiSha256Mac = null; });

        using (var db = world.OpenDb())
        {
            var report = KeystoreService.BackfillPinnedSpki(db, world.Files!.Directory, persist: true,
                name => name == KeyRef.TrustKeystore ? null : SignerKeystoreFiles.CertsSecondary);
            Assert.Empty(report.Backfilled);
            Assert.Contains(report.Failed, f => f.StartsWith(KeyRef.TrustKeystore, StringComparison.Ordinal) && f.Contains("could not be resolved"));
        }
        Assert.Equal((null, null), RowOf(world, KeyRef.TrustKeystore));
    }

    [Theory]
    [InlineData("pin")]
    [InlineData("mac")]
    public void The_backfill_stores_the_pin_and_its_mac_and_the_keystores_unlock_again(string removed)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var original = RowOf(world, KeyRef.TrustKeystore);
        AlterRow(world, KeyRef.TrustKeystore, row =>
        {
            row.SigningCaSpkiSha256Mac = null;
            if (removed == "pin") row.SigningCaSpkiSha256 = null;
        });
        Assert.Throws<SecurityException>(() => world.Restart());

        using (var db = world.OpenDb())
        {
            var report = KeystoreService.BackfillPinnedSpki(db, world.Files!.Directory, persist: true,
                name => KeystoreYamlLoader.LoadSecondaryPassphrase(world.Files.YamlPath, name));
            Assert.Empty(report.Failed);
            var backfilled = Assert.Single(report.Backfilled);
            Assert.StartsWith(KeyRef.TrustKeystore, backfilled, StringComparison.Ordinal);
        }

        var after = RowOf(world, KeyRef.TrustKeystore);
        Assert.Equal(original.Pin, after.Pin);
        Assert.NotNull(after.Mac);
        world.Restart();
    }

    [Fact]
    public void The_backfill_refuses_a_file_signed_by_another_ca_than_the_other_keystores_are_pinned_to()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var files = world.Files!;
        // ca-trust.keystore re-signed by another CA in the database, its pin removed: the search
        // over every CA finds that CA, which is not the system signer the other rows pin.
        var path = files.Path(KeyRef.TrustKeystore);
        var other = world["ca-ec"];
        using (var db = world.OpenDb())
        {
            var main = ModularCA.Keystore.Utils.KeystoreDbPassphraseLoader.RetrieveFromDatabase(db, KeyRef.TrustKeystore, SignerKeystoreFiles.TrustSecondary);
            using var service = new KeystoreService(path, main, SignerKeystoreFiles.TrustSecondary, PrivateKeyFactory.CreateKey(other.PrivateKeyPkcs8));
            service.SetTargetScryptParams(1 << 14, 8, 1);
            service.AddEntry(other.Certificate.GetEncoded(), SignerKeystoreFiles.TrustSecondary);
            service.Save();
        }
        AlterRow(world, KeyRef.TrustKeystore, row => { row.SigningCaSpkiSha256 = null; row.SigningCaSpkiSha256Mac = null; });

        using (var db = world.OpenDb())
        {
            var report = KeystoreService.BackfillPinnedSpki(db, files.Directory, persist: true,
                name => KeystoreYamlLoader.LoadSecondaryPassphrase(files.YamlPath, name));
            Assert.Empty(report.Backfilled);
            Assert.Contains(report.Failed, f => f.Contains("the other keystores are pinned to", StringComparison.Ordinal));
        }
        Assert.Equal((null, null), RowOf(world, KeyRef.TrustKeystore));
    }

    [Fact]
    public void A_restore_without_the_secondary_passphrase_is_refused_unless_allowed_and_nothing_is_replaced()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var files = world.Files!;
        var livePath = files.Path(KeyRef.TrustKeystore);
        var bytes = File.ReadAllBytes(livePath);
        var missingYaml = Path.Combine(files.Directory, "no-such-keystore.yaml");

        var strict = new FileKeystorePersistence(files.Directory, missingYaml, world.Scopes, world.Keystore);
        var ex = Assert.Throws<SecurityException>(() => strict.ImportKeystoreFile(KeyRef.TrustKeystore, bytes));
        Assert.Contains("--allow-unauthenticated-keystore-pin", ex.Message, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFiles(files.Directory, KeyRef.TrustKeystore + ".bak.*"));

        var allowed = new FileKeystorePersistence(files.Directory, missingYaml, world.Scopes, world.Keystore, allowUnauthenticatedPinOnRestore: true);
        allowed.ImportKeystoreFile(KeyRef.TrustKeystore, bytes);
        Assert.Single(Directory.GetFiles(files.Directory, KeyRef.TrustKeystore + ".bak.*"));
    }

    [Fact]
    public void A_restore_refuses_a_database_row_without_its_mac()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var files = world.Files!;
        var bytes = File.ReadAllBytes(files.Path(KeyRef.TrustKeystore));
        AlterRow(world, KeyRef.TrustKeystore, row => row.SigningCaSpkiSha256Mac = null);

        var persistence = new FileKeystorePersistence(files.Directory, files.YamlPath, world.Scopes, world.Keystore);
        var ex = Assert.Throws<SecurityException>(() => persistence.ImportKeystoreFile(KeyRef.TrustKeystore, bytes));
        Assert.Contains(KeystoreService.BackfillCommand, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void The_restore_preflight_names_the_secondary_that_cannot_be_resolved()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        Assert.Null(KeystoreYamlLoader.DescribeUnresolvedBootstrapSecondary(world.Files!.YamlPath));

        var onlyCerts = Path.Combine(world.Files.Directory, "only-certs.yaml");
        File.WriteAllLines(onlyCerts, [$"{KeyRef.DefaultKeystore}: {SignerKeystoreFiles.CertsSecondary}"]);
        var missing = KeystoreYamlLoader.DescribeUnresolvedBootstrapSecondary(onlyCerts);
        Assert.NotNull(missing);
        Assert.Contains(KeyRef.TrustKeystore, missing, StringComparison.Ordinal);
        Assert.DoesNotContain(SignerKeystoreFiles.CertsSecondary, missing, StringComparison.Ordinal);
    }

    /// <summary>
    /// A row changed to ask for more scrypt memory than the 1 GiB ceiling (here 2 GiB) fails its
    /// MAC, and neither the load nor the probe that tells a wrong secondary from an altered row
    /// runs scrypt with it: the load stops with the loader's refusal at once.
    /// </summary>
    [Fact]
    public void A_row_whose_scrypt_cost_was_raised_past_the_ceiling_is_refused_before_scrypt_runs()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        AlterRow(world, KeyRef.TrustKeystore, row => { row.ScryptN = 1 << 20; row.ScryptR = 16; });

        var started = System.Diagnostics.Stopwatch.StartNew();
        var refused = Assert.Throws<InvalidDataException>(() => world.Restart());

        Assert.Contains("scrypt was not run", refused.Message, StringComparison.Ordinal);
        Assert.Contains("2048 MiB", refused.Message, StringComparison.Ordinal);
        using (var db = world.OpenDb())
            Assert.Throws<InvalidDataException>(() => ModularCA.Keystore.Utils.KeystoreDbPassphraseLoader.RetrieveFromDatabase(db, KeyRef.TrustKeystore, SignerKeystoreFiles.TrustSecondary));
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(30), $"took {started.Elapsed}");
    }

    /// <summary>
    /// What lets a row's cost above the ceiling through: a version 2 or later MAC that verifies,
    /// since it covers N, r and p, as on a row made under a cost saved before the ceiling.
    /// </summary>
    [Fact]
    public void Only_a_row_whose_mac_covers_and_verifies_its_cost_is_trusted_with_a_cost_above_the_ceiling()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        using var db = world.OpenDb();
        var row = db.Keystores.Single(k => k.Name == KeyRef.TrustKeystore);
        Assert.True(KeystoreService.RowCostIsAuthenticated(row, SignerKeystoreFiles.TrustSecondary));
        Assert.False(KeystoreService.RowCostIsAuthenticated(row, "another secondary"));

        row.ScryptN = 1 << 20;
        row.ScryptR = 32;
        Assert.False(KeystoreService.RowCostIsAuthenticated(row, SignerKeystoreFiles.TrustSecondary));
        row.SigningCaSpkiSha256Mac = KeystoreService.ComputeKeystoreRowMac(row, SignerKeystoreFiles.TrustSecondary);
        Assert.True(KeystoreService.RowCostIsAuthenticated(row, SignerKeystoreFiles.TrustSecondary));

        // A version 1 MAC covers the pin alone.
        row.SigningCaSpkiSha256Mac = KeystoreService.ComputeLegacySpkiPinMac(row.SigningCaSpkiSha256!, SignerKeystoreFiles.TrustSecondary);
        Assert.False(KeystoreService.RowCostIsAuthenticated(row, SignerKeystoreFiles.TrustSecondary));
    }
}
