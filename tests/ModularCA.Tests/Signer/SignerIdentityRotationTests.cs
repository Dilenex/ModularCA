using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Journal;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Signer.Client;
using ModularCA.Signer.Identity;
using ModularCA.Signer.Server;
using ModularCA.Tests.Journal;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// <c>--role signer --rekey-identity prepare|promote|finish --apply</c> over the pod's layout (the
/// signer in its own directory, the node's half in the node's <c>config.yaml</c>) and the shared
/// one: after every step, and after a stop following any single file write, a real signer listener
/// and a real node channel built from the files admit each other in both restart orders (the node
/// restarted first while the signer still runs on what it read before the step, and the reverse),
/// and the pod's init containers still pass and change nothing; each step repeated changes nothing
/// and says so; a step out of order is refused and changes nothing; P-384 identities rotate and
/// RSA or ML-DSA ones are refused. Also the pin set itself and the journal record of a changed
/// channel identity (<see cref="SignerChannelIdentityRecord"/>).
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class SignerIdentityRotationTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "mca-rekeyid-" + Guid.NewGuid().ToString("N"));
    private readonly string _base;
    private readonly string _config;
    private readonly string _dir;

    /// <summary>Creates the application directory with its config/ and the signer's directory.</summary>
    public SignerIdentityRotationTests()
    {
        _base = Path.Combine(_root, "app");
        _config = Path.Combine(_base, "config");
        _dir = Path.Combine(_root, "signer");
        Directory.CreateDirectory(_config);
        Directory.CreateDirectory(_dir);
    }

    /// <summary>Removes the temporary root.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string NodeConfig => Path.Combine(_config, "config.yaml");
    private SignerPaths Paths => SignerPaths.Dedicated(_base, _dir);
    private string ServerPath => Path.Combine(_dir, "signer-server.pfx");
    private string CaPath => Path.Combine(_dir, "signer-identity-ca.pfx");
    private string ClientPath => Path.Combine(_config, "signer-client.pfx");

    // ---- The three steps, both restart orders ----

    [Fact]
    public async Task Each_step_keeps_the_channel_working_in_both_restart_orders_and_the_pod_still_starts()
    {
        PodWithIdentity();
        var signer = SignerNow();
        var node = NodeNow();
        await AssertChannel(signer, node);
        var originalServerPin = SpkiPin.Compute(Load(signer.Server));

        foreach (var step in new[] { "prepare", "promote", "finish" })
        {
            var (code, output, error) = Rotate(step);
            Assert.True(code == 0, $"{step}: {error}");
            Assert.DoesNotContain("already done", output);
            await AssertBothOrders(signer, node);
            AssertPodStartsUnchanged();
            signer = SignerNow();
            node = NodeNow();
        }

        // The end state: a new identity, one pin each side, the old files kept as .bak.
        Assert.NotEqual(originalServerPin, SpkiPin.Compute(Load(signer.Server)));
        Assert.Single(SpkiPin.NormalizeSet(signer.Pins)!);
        Assert.Single(SpkiPin.NormalizeSet(node.Pins)!);
        Assert.True(File.Exists(ServerPath + ".bak"));
        Assert.True(File.Exists(CaPath + ".bak"));
        Assert.True(File.Exists(ClientPath + ".bak"));
        Assert.Empty(Directory.GetFiles(_dir, "*.next").Concat(Directory.GetFiles(_config, "*.next")));
        using (var ca = Pkcs12Files.Load(CaPath, string.Empty))
        using (var server = Load(signer.Server))
            Assert.Equal(server.Issuer, ca.Subject);

        // And the old identity is no longer admitted: the check the steps rely on is a real one.
        Assert.False(await Connects(signer, new NodeView(File.ReadAllBytes(ClientPath + ".bak"), string.Empty, node.Pins)));

        // Each step left its record in the signer's audit journal, for the node to read.
        var events = string.Join("\n", Directory.GetFiles(Path.Combine(_dir, SignerPaths.AuditJournalDirectoryName)).Select(File.ReadAllText));
        foreach (var step in new[] { "prepare", "promote", "finish" })
            Assert.Contains($"step {step}", events);
        Assert.Contains("SignerIdentityRotated", events);
    }

    [Fact]
    public async Task The_shared_layout_rotates_with_both_pin_sets_in_one_config_yaml()
    {
        File.WriteAllText(NodeConfig, "Signer:\n  Listen: \"127.0.0.1:8446\"\n");
        var shared = SignerPaths.Shared(_base);
        Assert.Equal(0, SignerIdentityInitTests.RunIdentity(["--role", "signer", "--init-identity"], SharedSigner(), shared));
        Assert.Equal(0, SignerIdentityInitTests.RunIdentity(["--role", "signer", "--issue-node-identity", "--apply", NodeConfig], SharedSigner(), shared));
        var serverPath = Path.Combine(_config, "signer-server.pfx");
        SignerView SharedSignerNow() => new(File.ReadAllBytes(serverPath), string.Empty, SharedSigner().PinnedClientSpki);
        NodeView SharedNodeNow() => new(File.ReadAllBytes(ClientPath), string.Empty, SharedSigner().PinnedServerSpki);
        var signer = SharedSignerNow();
        var node = SharedNodeNow();

        foreach (var step in new[] { "prepare", "promote", "finish" })
        {
            var (code, _, error) = Rotate(step, shared, SharedSigner());
            Assert.True(code == 0, $"{step}: {error}");
            var s = SharedSignerNow();
            var n = SharedNodeNow();
            await AssertChannel(signer, n);
            await AssertChannel(s, n);
            await AssertChannel(s, node);
            signer = s;
            node = n;
        }
        Assert.Single(SpkiPin.NormalizeSet(SharedSigner().PinnedClientSpki)!);

        // A file other than the one the signer reads is refused in the shared layout.
        var other = Path.Combine(_root, "other.yaml");
        File.Copy(NodeConfig, other);
        Assert.Equal(1, Rotate("prepare", shared, SharedSigner(), other).Code);
    }

    // ---- A stop after any single file write ----

    [Theory]
    [InlineData("prepare")]
    [InlineData("promote")]
    [InlineData("finish")]
    public async Task A_stop_after_any_file_write_leaves_both_processes_able_to_start_and_running_the_step_again_completes_it(string step)
    {
        var steps = new[] { "prepare", "promote", "finish" };
        var stops = 0;
        for (var stopAfter = 1; ; stopAfter++)
        {
            ResetRoot();
            PodWithIdentity();
            foreach (var before in steps.TakeWhile(s => s != step))
                Assert.Equal(0, Rotate(before).Code);
            var signer = SignerNow();
            var node = NodeNow();

            var writes = 0;
            string? stoppedAt = null;
            try
            {
                Rotate(step, afterWrite: path =>
                {
                    if (++writes == stopAfter)
                    {
                        stoppedAt = path;
                        throw new SimulatedStop();
                    }
                });
            }
            catch (SimulatedStop)
            {
            }
            if (stoppedAt == null)
                break;
            stops++;

            // Each process, started now from the files as the stop left them, admits the other,
            // whichever starts first; and the pod's init containers pass.
            await AssertBothOrders(signer, node, $"{step}, stop after write {stopAfter} ({Path.GetFileName(stoppedAt)})");
            Assert.Equal((0, 0, 0), PodInitContainers());

            // Running the step again completes it, and the channel still works.
            var again = Rotate(step);
            Assert.True(again.Code == 0, $"{step} again after write {stopAfter}: {again.Error}");
            await AssertBothOrders(signer, node, $"{step}, completed after a stop after write {stopAfter}");

            // And the remaining steps take it to the end.
            foreach (var after in steps.SkipWhile(s => s != step).Skip(1))
                Assert.Equal(0, Rotate(after).Code);
            await AssertChannel(SignerNow(), NodeNow());
            Assert.Single(SpkiPin.NormalizeSet(SignerNow().Pins)!);
        }
        Assert.True(stops >= 2, $"{step} wrote fewer files than expected ({stops}).");
    }

    // ---- Repetition and order ----

    [Fact]
    public void Each_step_repeated_changes_nothing_and_says_so()
    {
        PodWithIdentity();
        foreach (var step in new[] { "prepare", "promote", "finish" })
        {
            Assert.Equal(0, Rotate(step).Code);
            var before = Snapshot();
            var (code, output, _) = Rotate(step);
            Assert.Equal(0, code);
            Assert.Contains("already done", output);
            Assert.Equal(before, Snapshot());
        }
    }

    [Fact]
    public void A_step_out_of_order_is_refused_and_changes_nothing()
    {
        PodWithIdentity();
        var before = Snapshot();

        var promote = Rotate("promote");
        Assert.Equal(1, promote.Code);
        Assert.Contains("Nothing is prepared", promote.Error);
        Assert.Equal(before, Snapshot());

        // finish with nothing to finish has nothing to remove.
        Assert.Contains("already done", Rotate("finish").Output);
        Assert.Equal(before, Snapshot());

        Assert.Equal(0, Rotate("prepare").Code);
        var prepared = Snapshot();
        var finish = Rotate("finish");
        Assert.Equal(1, finish.Code);
        Assert.Contains("comes after promote", finish.Error);
        Assert.Equal(prepared, Snapshot());

        Assert.Equal(0, Rotate("promote").Code);
        var promoted = Snapshot();
        var prepare = Rotate("prepare");
        Assert.Equal(1, prepare.Code);
        Assert.Contains("promoted and not finished", prepare.Error);
        Assert.Equal(promoted, Snapshot());

        // Without --apply, or with an unknown step, nothing runs.
        Assert.Equal(1, RunRotation(["--role", "signer", SignerPaths.Flag, _dir, "--rekey-identity", "finish"], SignerSettings(), Paths).Code);
        Assert.Equal(1, RunRotation(["--role", "signer", SignerPaths.Flag, _dir, "--rekey-identity", "later", "--apply", NodeConfig], SignerSettings(), Paths).Code);
        Assert.Equal(promoted, Snapshot());
    }

    [Fact]
    public void Promote_with_a_prepare_that_did_not_add_both_pins_is_refused()
    {
        PodWithIdentity();
        var writes = 0;
        try
        {
            // Stopped after the three files and the node's pins, before the signer's.
            Rotate("prepare", afterWrite: _ => { if (++writes == 4) throw new SimulatedStop(); });
        }
        catch (SimulatedStop)
        {
        }
        var before = Snapshot();

        var promote = Rotate("promote");

        Assert.Equal(1, promote.Code);
        Assert.Contains("Run prepare again", promote.Error);
        Assert.Equal(before, Snapshot());
    }

    // ---- Key algorithms ----

    [Fact]
    public async Task A_p384_identity_rotates_and_rsa_or_ml_dsa_are_refused()
    {
        PodWithIdentity();
        var signer = SignerNow();
        var node = NodeNow();

        foreach (var refused in new[] { "rsa-2048", "ml-dsa-65", "ecdsa-p521" })
        {
            var result = Rotate("prepare", extra: ["--identity-key", refused]);
            Assert.Equal(1, result.Code);
            Assert.Contains("ecdsa-p256 or ecdsa-p384", result.Error);
            Assert.Empty(Directory.GetFiles(_dir, "*.next"));
        }

        Assert.Equal(0, Rotate("prepare", extra: ["--identity-key", "ecdsa-p384"]).Code);
        using (var next = Pkcs12Files.Load(ServerPath + ".next", string.Empty))
            Assert.Equal(SignerIdentityKeyAlgorithm.EcdsaP384, SignerIdentity.KeyAlgorithmOf(next));
        await AssertBothOrders(signer, node);
        foreach (var step in new[] { "promote", "finish" })
        {
            (signer, node) = (SignerNow(), NodeNow());
            Assert.Equal(0, Rotate(step).Code);
            await AssertBothOrders(signer, node);
        }
        using (var client = Pkcs12Files.Load(ClientPath, string.Empty))
            Assert.Equal(SignerIdentityKeyAlgorithm.EcdsaP384, SignerIdentity.KeyAlgorithmOf(client));

        // A later rotation keeps P-384 unless told otherwise.
        Assert.Equal(0, Rotate("prepare").Code);
        using (var next = Pkcs12Files.Load(ServerPath + ".next", string.Empty))
            Assert.Equal(SignerIdentityKeyAlgorithm.EcdsaP384, SignerIdentity.KeyAlgorithmOf(next));
    }

    [Fact]
    public void Init_identity_takes_p384_and_refuses_other_keys()
    {
        var signer = new SignerConfig { Listen = "127.0.0.1:18446" };
        Assert.Equal(1, SignerIdentityInitTests.RunIdentity(["--init-identity", "--identity-key", "ml-dsa-65"], signer, Paths));
        Assert.False(File.Exists(CaPath));
        Assert.Equal(1, SignerIdentityInitTests.RunIdentity(["--init-identity", "--identity-key", "rsa"], signer, Paths));
        Assert.False(File.Exists(CaPath));

        Assert.Equal(0, SignerIdentityInitTests.RunIdentity(["--init-identity", "--identity-key", "ecdsa-p384"], signer, Paths));
        using var ca = Pkcs12Files.Load(CaPath, string.Empty);
        using var server = Pkcs12Files.Load(ServerPath, string.Empty);
        Assert.Equal(SignerIdentityKeyAlgorithm.EcdsaP384, SignerIdentity.KeyAlgorithmOf(ca));
        Assert.Equal(SignerIdentityKeyAlgorithm.EcdsaP384, SignerIdentity.KeyAlgorithmOf(server));
        // A second run finds it whole.
        Assert.Equal(0, SignerIdentityInitTests.RunIdentity(["--init-identity"], signer, Paths));
    }

    [Fact]
    public void Only_ecdsa_p256_and_p384_parse_as_identity_keys()
    {
        Assert.True(SignerIdentity.TryParseKeyAlgorithm("ECDSA-P256", out var p256, out _));
        Assert.Equal(SignerIdentityKeyAlgorithm.EcdsaP256, p256);
        Assert.True(SignerIdentity.TryParseKeyAlgorithm("ecdsa-p384", out var p384, out _));
        Assert.Equal(SignerIdentityKeyAlgorithm.EcdsaP384, p384);
        foreach (var other in new[] { "rsa-3072", "ml-dsa-44", "ml-dsa-65", "mldsa65-ecdsa-p384-sha512", "ed25519", "", null })
        {
            Assert.False(SignerIdentity.TryParseKeyAlgorithm(other, out _, out var problem));
            Assert.Contains("ecdsa-p256 or ecdsa-p384", problem);
        }
    }

    // ---- Pin sets ----

    [Fact]
    public void A_pin_set_reads_the_old_single_value_and_lists_and_refuses_any_bad_entry()
    {
        var a = new string('a', 64);
        var b = new string('B', 64);
        var colons = string.Join(":", Enumerable.Range(0, 32).Select(_ => "AA"));
        var spaced = string.Join(" ", Enumerable.Range(0, 32).Select(_ => "aa"));

        Assert.Equal([a], SpkiPin.NormalizeSet(a)!);
        Assert.Equal([a], SpkiPin.NormalizeSet("sha256:" + colons)!);
        Assert.Equal([a], SpkiPin.NormalizeSet(spaced)!);
        Assert.Equal([a, b.ToLowerInvariant()], SpkiPin.NormalizeSet($"{a}, {b}")!);
        Assert.Equal([a, b.ToLowerInvariant()], SpkiPin.NormalizeSet($"{a} {b}")!);
        Assert.Equal([a, b.ToLowerInvariant()], SpkiPin.NormalizeSet($"{a};\n{b}\n")!);
        Assert.Equal([a], SpkiPin.NormalizeSet($"{a},{a}")!);

        Assert.Null(SpkiPin.NormalizeSet(null));
        Assert.Null(SpkiPin.NormalizeSet(" , "));
        Assert.Null(SpkiPin.NormalizeSet($"{a}, abcd"));
        Assert.Null(SpkiPin.NormalizeSet($"{a} xyz"));
        Assert.Equal($"{a}, {b}", SpkiPin.FormatSet([a, b]));
    }

    [Fact]
    public void A_certificate_matches_a_set_that_holds_its_pin_and_an_empty_or_bad_set_matches_nothing()
    {
        var now = DateTimeOffset.UtcNow;
        using var ca = SignerIdentity.CreateIdentityCa(now);
        using var one = SignerIdentity.IssueClientCertificate(ca, now);
        using var two = SignerIdentity.IssueClientCertificate(ca, now);
        var pinOne = SpkiPin.Compute(one);
        var pinTwo = SpkiPin.Compute(two);

        Assert.True(SpkiPin.MatchesSet(one, pinOne));
        Assert.True(SpkiPin.MatchesSet(two, $"{pinOne}, {pinTwo}"));
        Assert.False(SpkiPin.MatchesSet(two, pinOne));
        Assert.False(SpkiPin.MatchesSet(one, $"{pinOne}, not-a-pin"));
        Assert.False(SpkiPin.MatchesSet(one, ""));
        Assert.False(SpkiPin.Matches(one, (IReadOnlyCollection<string>)Array.Empty<string>()));
        // The single-pin form is unchanged: a set is not one pin.
        Assert.False(SpkiPin.Matches(one, $"{pinOne}, {pinTwo}"));
        Assert.True(SpkiPin.Matches(one, pinOne));
    }

    [Fact]
    public void Both_ends_of_the_channel_take_a_set_and_refuse_to_open_with_a_bad_one()
    {
        var now = DateTimeOffset.UtcNow;
        using var ca = SignerIdentity.CreateIdentityCa(now);
        using var server = SignerIdentity.IssueServerCertificate(ca, "127.0.0.1", now);
        using var client = SignerIdentity.IssueClientCertificate(ca, now);
        var good = $"{SpkiPin.Compute(client)}, {new string('c', 64)}";

        var app = SignerServerHost.Build(new SignerServerOptions(IPAddress.Loopback, 0, server, good), b => b.Services.AddSingleton<ISigningService>(new SettingsTestSigner()));
        Assert.NotNull(app);
        Assert.Throws<ArgumentException>(() => SignerServerHost.Build(new SignerServerOptions(IPAddress.Loopback, 0, server, good + ", zz"), _ => { }));
        Assert.Throws<ArgumentException>(() => SignerServerHost.Build(new SignerServerOptions(IPAddress.Loopback, 0, server, ""), _ => { }));

        using (new RemoteSigningService(new RemoteSignerOptions(new Uri("https://127.0.0.1:1"), client, $"{SpkiPin.Compute(server)}, {new string('d', 64)}"), NullLogger<RemoteSigningService>.Instance))
        {
        }
        Assert.Throws<ArgumentException>(() => new RemoteSigningService(new RemoteSignerOptions(new Uri("https://127.0.0.1:1"), client, "dd, ee"), NullLogger<RemoteSigningService>.Instance));
    }

    // ---- The journal record of a changed channel identity ----

    [Fact]
    public async Task A_changed_channel_identity_is_journaled_once_per_change_and_not_on_an_unchanged_restart()
    {
        using var sandbox = new JournalSandbox();
        var s0 = RandomNumberGenerator.GetBytes(32);
        var s1 = RandomNumberGenerator.GetBytes(32);
        var c0 = RandomNumberGenerator.GetBytes(32);
        var c1 = RandomNumberGenerator.GetBytes(32);
        SignerJournal Open() => new(() => sandbox.Options(), new SignerJournalSettings(sandbox.Home, true, "0.0.0-test", new byte[32]), NullLogger.Instance);

        await using (var journal = Open())
        {
            Assert.True(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s0, [c0]));
            Assert.False(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s0, [c0]));
        }
        // Restarts: unchanged, then each step of a rotation.
        await using (var journal = Open())
            Assert.False(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s0, [c0]));
        await using (var journal = Open())
            Assert.True(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s0, [c0, c1]));
        await using (var journal = Open())
            Assert.False(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s0, [c1, c0, c1]));
        await using (var journal = Open())
            Assert.True(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s1, [c0, c1]));
        await using (var journal = Open())
            Assert.True(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s1, [c1]));
        await using (var journal = Open())
            Assert.False(await SignerChannelIdentityRecord.RecordIfChangedAsync(journal, s1, [c1]));

        var records = sandbox.Records()
            .Where(r => r.Record.Type == RecordType.KeyOperation)
            .Select(r => KeyOperationPayload.Decode(r.Record.Payload))
            .ToList();
        Assert.Equal(4, records.Count);
        Assert.All(records, r => Assert.Equal(KeyOperationKind.ChannelIdentityChanged, r.KeyOp));
        Assert.All(records, r => Assert.Null(r.Ca));
        Assert.Equal(s1, records[^1].CaKey);
        Assert.Equal(c1, records[^1].AdmittedKeys);
        var sorted = new[] { c0, c1 }.OrderBy(Convert.ToHexStringLower, StringComparer.Ordinal).SelectMany(k => k).ToArray();
        Assert.Equal(sorted, records[1].AdmittedKeys);
        Assert.Null(sandbox.Verify().Fault);
    }

    [Fact]
    public void A_key_operation_payload_without_admitted_keys_decodes_as_before_and_a_bad_length_is_refused()
    {
        var plain = new KeyOperationPayload("ca", new byte[32], KeyOperationKind.Activated, 1);
        Assert.Null(KeyOperationPayload.Decode(plain.Encode()).AdmittedKeys);
        var withKeys = new KeyOperationPayload(null, new byte[32], KeyOperationKind.ChannelIdentityChanged, 1, AdmittedKeys: new byte[64]);
        Assert.Equal(64, KeyOperationPayload.Decode(withKeys.Encode()).AdmittedKeys!.Length);
        var bad = new KeyOperationPayload(null, new byte[32], KeyOperationKind.ChannelIdentityChanged, 1, AdmittedKeys: new byte[33]);
        Assert.Throws<FormatException>(() => KeyOperationPayload.Decode(bad.Encode()));
    }

    // ---- Helpers ----

    /// <summary>The pod after its first start: the signer's directory filled, both identities issued and applied.</summary>
    private void PodWithIdentity()
    {
        var config = new SystemConfig();
        config.JWT.Secret = "a-jwt-secret-only-the-node-reads";
        ConfigYamlWriter.Write(NodeConfig, config);
        YamlDbConfigLoader.Write(Path.Combine(_config, "db.yaml"), new YamlDbConfigLoader.DbYamlConfig
        {
            App = new() { Host = "db.example.test", Database = "modularca", Username = "mca_app", Password = "app-pass" },
            Audit = new() { Host = "db.example.test", Database = "modularca_audit", Username = "mca_audit", Password = "audit-pass" },
        });
        File.WriteAllText(Path.Combine(_config, "keystore.yaml"), "ca-certs.keystore: \"secondary\"\n");
        Assert.Equal((0, 0, 0), PodInitContainers());
    }

    /// <summary>The pod's init containers that touch the signer (the copy into its directory and the two identity steps), as it runs them at every start; returns their exit codes.</summary>
    private (int Migrate, int Init, int Node) PodInitContainers()
    {
        var migrate = RunMigration(SignerPaths.Shared(_base), Paths);
        var init = SignerIdentityInitTests.RunIdentity(["--role", "signer", SignerPaths.Flag, _dir, "--init-identity"], SignerSettings(), Paths);
        var node = SignerIdentityInitTests.RunIdentity(["--role", "signer", SignerPaths.Flag, _dir, "--issue-node-identity", "--apply", NodeConfig], SignerSettings(), Paths);
        return (migrate, init, node);
    }

    /// <summary>The init containers pass at this point of a rotation and leave the identity files and pins alone.</summary>
    private void AssertPodStartsUnchanged()
    {
        var before = Snapshot();
        Assert.Equal((0, 0, 0), PodInitContainers());
        Assert.Equal(before, Snapshot());
    }

    private void ResetRoot()
    {
        Dispose();
        Directory.CreateDirectory(_config);
        Directory.CreateDirectory(_dir);
    }

    private SignerConfig SignerSettings() => YamlConfigLoader.Load(Paths.ConfigPath, _ => { }).Signer;
    private SignerConfig NodeSettings() => YamlConfigLoader.Load(NodeConfig, _ => { }).Signer;
    private SignerConfig SharedSigner() => YamlConfigLoader.Load(NodeConfig, _ => { }).Signer;

    /// <summary>What the signer process reads at its start: its server certificate and the client pins it admits.</summary>
    private sealed record SignerView(byte[] Server, string Password, string Pins);

    /// <summary>What the node process reads at its start: its client certificate and the server pins it accepts.</summary>
    private sealed record NodeView(byte[] Client, string Password, string Pins);

    private SignerView SignerNow() => new(File.ReadAllBytes(ServerPath), SignerSettings().ServerCertificatePassword, SignerSettings().PinnedClientSpki);
    private NodeView NodeNow() => new(File.ReadAllBytes(ClientPath), NodeSettings().ClientCertificatePassword, NodeSettings().PinnedServerSpki);

    private static X509Certificate2 Load(byte[] pfx, string password = "") => Pkcs12Files.Load(pfx, password);

    /// <summary>
    /// The two restart orders after a step: the node started from the files now while the signer
    /// still runs on what it read before (<paramref name="signerBefore"/>), then both on the files
    /// now; and the signer started first while the node runs on what it read before.
    /// </summary>
    private async Task AssertBothOrders(SignerView signerBefore, NodeView nodeBefore, string? because = null)
    {
        var signer = SignerNow();
        var node = NodeNow();
        Assert.True(await Connects(signerBefore, node), $"node restarted first: {because}");
        Assert.True(await Connects(signer, node), $"both restarted: {because}");
        Assert.True(await Connects(signer, nodeBefore), $"signer restarted first: {because}");
    }

    private async Task AssertChannel(SignerView signer, NodeView node) => Assert.True(await Connects(signer, node));

    /// <summary>Whether a signer listener over <paramref name="signer"/> and a node channel over <paramref name="node"/> complete a call.</summary>
    private static async Task<bool> Connects(SignerView signer, NodeView node)
    {
        using var server = Load(signer.Server, signer.Password);
        using var client = Load(node.Client, node.Password);
        var app = SignerServerHost.Build(new SignerServerOptions(IPAddress.Loopback, 0, server, signer.Pins), builder =>
        {
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton<ISigningService>(new SettingsTestSigner());
        });
        await app.StartAsync();
        try
        {
            var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
            var port = new Uri(address.Replace("[::1]", "127.0.0.1")).Port;
            using var remote = new RemoteSigningService(
                new RemoteSignerOptions(new Uri($"https://127.0.0.1:{port}"), client, node.Pins) { ConnectTimeout = TimeSpan.FromSeconds(5), CallTimeout = TimeSpan.FromSeconds(10) },
                NullLogger<RemoteSigningService>.Instance);
            return (await remote.HealthAsync()).Backend != SignerHealth.UnreachableBackend;
        }
        finally
        {
            await app.StopAsync();
            await app.DisposeAsync();
        }
    }

    /// <summary>Every identity file and settings file of both directories with the hash of its contents, for a before-and-after comparison.</summary>
    private string Snapshot()
        => string.Join("\n", new[] { _config, _dir }.SelectMany(d => Directory.EnumerateFiles(d, "*", SearchOption.TopDirectoryOnly))
            .Where(f => f.Contains(".pfx", StringComparison.Ordinal) || f.EndsWith(".yaml", StringComparison.Ordinal))
            .OrderBy(f => f, StringComparer.Ordinal)
            .Select(f => $"{f} {Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(f)))}"));

    private (int Code, string Output, string Error) Rotate(string step, Action<string>? afterWrite = null, string[]? extra = null)
        => RunRotation(["--role", "signer", SignerPaths.Flag, _dir, "--rekey-identity", step, "--apply", NodeConfig, .. extra ?? []], SignerSettings(), Paths, afterWrite);

    private (int Code, string Output, string Error) Rotate(string step, SignerPaths paths, SignerConfig signer, string? applyTo = null)
        => RunRotation(["--role", "signer", "--rekey-identity", step, "--apply", applyTo ?? NodeConfig], signer, paths);

    /// <summary>Runs <c>SignerIdentityRotation.Run</c> from the built API; returns its exit code and what it wrote.</summary>
    private static (int Code, string Output, string Error) RunRotation(string[] args, SignerConfig signer, SignerPaths paths, Action<string>? afterWrite = null)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Startup.SignerIdentityRotation");
        var run = type.GetMethod("Run", BindingFlags.Public | BindingFlags.Static)!;
        using var output = new StringWriter();
        using var error = new StringWriter();
        try
        {
            var code = (int)run.Invoke(null, [args, signer, paths, output, error, afterWrite])!;
            return (code, output.ToString(), error.ToString());
        }
        catch (TargetInvocationException ex) when (ex.InnerException != null)
        {
            throw ex.InnerException;
        }
    }

    private static int RunMigration(SignerPaths from, SignerPaths to)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Startup.SignerDirectoryMigration");
        var run = type.GetMethod("Run", BindingFlags.Public | BindingFlags.Static)!;
        using var output = new StringWriter();
        using var error = new StringWriter();
        try
        {
            return (int)run.Invoke(null, [from, to, output, error])!;
        }
        catch (TargetInvocationException ex) when (ex.InnerException != null)
        {
            throw ex.InnerException;
        }
    }

    /// <summary>The stop a test makes after a chosen file write: what a crash or a kill leaves.</summary>
    private sealed class SimulatedStop : Exception;
}
