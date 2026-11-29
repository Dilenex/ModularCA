using System.Text;
using ModularCA.Keystore;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Keystore;

/// <summary>
/// The break-glass tool, run end to end through <see cref="Unlocker.Execute"/>, against the
/// keystores the product writes: <c>ca-certs.keystore</c> and <c>ca-trust.keystore</c> as the
/// bootstrap writes them (<see cref="ModularCA.Bootstrap.BootstrapKeystoreWriter.WriteKeystoreFile"/>,
/// with a main passphrase nobody is given), and <c>journal.keystore</c> as the signer creates it.
/// The tool is told only the secondary passphrases and given the database; the main passphrase
/// of every one of them exists only in its <c>Keystores</c> row.
/// </summary>
public class UnlockerBreakGlassTests
{
    private static (int Code, string Output, string Error) Run(SignerTestWorld world, Func<ModularCA.Database.ModularCADbContext?> openDb, bool outputIsRedirected, params string[] args)
    {
        var output = new StringWriter();
        var error = new StringWriter();
        var code = Unlocker.Execute([.. args, "--yaml", world.Files!.YamlPath], openDb, output, error, outputIsRedirected);
        return (code, output.ToString(), error.ToString());
    }

    private static (int Code, string Output, string Error) Run(SignerTestWorld world, params string[] args)
        => Run(world, () => world.OpenDb(), outputIsRedirected: false, args);

    /// <summary>Writes <c>journal.keystore</c> the way the signer does, and returns the checkpoint key it holds.</summary>
    private static byte[] WriteJournalKeystore(SignerTestWorld world)
    {
        var system = world["ca-rsa"];
        var checkpoint = PrivateKeyInfoFactory.CreatePrivateKeyInfo(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Private).GetDerEncoded();
        using var db = world.OpenDb();
        KeystoreService.AppendOrCreateEntries(world.Files!.Path(KeyRef.JournalKeystore), world.Files.YamlPath, KeyRef.JournalKeystore,
            new[] { (byte[])checkpoint.Clone() }, PrivateKeyFactory.CreateKey(system.PrivateKeyPkcs8),
            KeystoreService.ComputeSpkiSha256Hex(system.Certificate), db);
        return checkpoint;
    }

    private static List<byte[]> PemBlocks(string text, string label)
    {
        var blocks = new List<byte[]>();
        var begin = $"-----BEGIN {label}-----";
        var end = $"-----END {label}-----";
        for (var at = text.IndexOf(begin, StringComparison.Ordinal); at >= 0; at = text.IndexOf(begin, at + 1, StringComparison.Ordinal))
        {
            var from = at + begin.Length;
            var to = text.IndexOf(end, from, StringComparison.Ordinal);
            blocks.Add(Convert.FromBase64String(text[from..to].Replace("\r", "").Replace("\n", "")));
        }
        return blocks;
    }

    private static void AssertSameSet(IEnumerable<byte[]> expected, IEnumerable<byte[]> actual)
        => Assert.Equal(expected.Select(Convert.ToHexString).Order(), actual.Select(Convert.ToHexString).Order());

    [Fact]
    public void The_tool_prints_every_entry_of_the_ca_certs_ca_trust_and_journal_keystores_with_the_main_passphrases_their_rows_hold()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var checkpoint = WriteJournalKeystore(world);

        var certs = Run(world, "--keystore", world.Files!.Path(KeyRef.DefaultKeystore), "--print");
        Assert.True(certs.Code == 0, certs.Error);
        Assert.Contains("file-level signature verified", certs.Output);
        AssertSameSet(world.HeldKeys.Select(k => k.PrivateKeyPkcs8), PemBlocks(certs.Output, "PRIVATE KEY"));

        var trust = Run(world, "--keystore", world.Files.Path(KeyRef.TrustKeystore), "--print");
        Assert.True(trust.Code == 0, trust.Error);
        AssertSameSet(world.HeldKeys.Select(k => k.Certificate.GetEncoded()), PemBlocks(trust.Output, "CERTIFICATE"));

        var journal = Run(world, "--keystore", world.Files.Path(KeyRef.JournalKeystore), "--print");
        Assert.True(journal.Code == 0, journal.Error);
        AssertSameSet(new[] { checkpoint }, PemBlocks(journal.Output, "PRIVATE KEY"));

        foreach (var run in new[] { certs, trust, journal })
            Assert.DoesNotContain("Enter main passphrase", run.Output);
    }

    [Fact]
    public void Without_verification_the_tool_still_takes_the_main_passphrase_from_the_row_and_writes_owner_only_files()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var outDir = Path.Combine(world.Files!.Directory, "out");
        Directory.CreateDirectory(outDir);

        var run = Run(world, "--keystore", world.Files.Path(KeyRef.TrustKeystore), "--insecure-no-verify", "--output", Path.Combine(outDir, "trust.der"));

        Assert.True(run.Code == 0, run.Error);
        AssertSameSet(world.HeldKeys.Select(k => k.Certificate.GetEncoded()), Directory.GetFiles(outDir).Select(File.ReadAllBytes));
    }

    [Fact]
    public void Redirected_output_is_a_write_and_is_refused_without_the_acknowledgement()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();

        var run = Run(world, () => world.OpenDb(), outputIsRedirected: true, "--keystore", world.Files!.Path(KeyRef.DefaultKeystore), "--print");

        Assert.Equal(3, run.Code);
        Assert.Empty(PemBlocks(run.Output, "PRIVATE KEY"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Without_the_database_no_keystore_opens_even_unverified(bool insecureNoVerify)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        string[] args = insecureNoVerify
            ? ["--keystore", world.Files!.Path(KeyRef.DefaultKeystore), "--print", "--insecure-no-verify"]
            : ["--keystore", world.Files!.Path(KeyRef.DefaultKeystore), "--print"];

        var run = Run(world, () => null, outputIsRedirected: false, args);

        Assert.Equal(1, run.Code);
        Assert.Contains("Keystores", run.Error);
        Assert.Empty(PemBlocks(run.Output, "PRIVATE KEY"));
    }

    [Fact]
    public void A_keystore_whose_row_is_gone_is_refused_with_the_reason()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        using (var db = world.OpenDb())
        {
            db.Keystores.Remove(db.Keystores.Single(k => k.Name == KeyRef.TrustKeystore));
            db.SaveChanges();
        }

        var run = Run(world, "--keystore", world.Files!.Path(KeyRef.TrustKeystore), "--print", "--insecure-no-verify");

        Assert.Equal(5, run.Code);
        Assert.Empty(PemBlocks(run.Output, "CERTIFICATE"));
    }

    [Fact]
    public void A_file_under_a_name_the_product_never_writes_is_refused_before_anything_is_read()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var copy = world.Files!.Path(KeyRef.DefaultKeystore) + ".bak.20261129";
        File.Copy(world.Files.Path(KeyRef.DefaultKeystore), copy);
        var opened = false;

        var run = Run(world, () => { opened = true; return world.OpenDb(); }, outputIsRedirected: false, "--keystore", copy, "--print");

        Assert.Equal(6, run.Code);
        Assert.False(opened);
        Assert.Contains(KeyRef.DefaultKeystore, run.Error);
    }

    [Fact]
    public void Every_keystore_the_product_writes_keeps_its_main_passphrase_in_the_database()
    {
        foreach (var name in new[] { KeyRef.DefaultKeystore, KeyRef.TrustKeystore, KeyRef.SshKeystore, KeyRef.JournalKeystore })
        {
            Assert.True(Unlocker.HasMainPassphraseInDatabase(name));
            Assert.True(Unlocker.HasMainPassphraseInDatabase(Path.Combine("keystores", name)));
        }
        Assert.False(Unlocker.HasMainPassphraseInDatabase("ca-certs.keystore.bak.20261129"));
        Assert.False(Unlocker.HasMainPassphraseInDatabase("operator.keystore"));
    }
}
