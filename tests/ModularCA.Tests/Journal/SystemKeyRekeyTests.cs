using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Keystore.Services;
using ModularCA.Keystore.Signing;
using ModularCA.Keystore.Utils;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Journal;

/// <summary>
/// The re-key of the system signing CA and the move of the system key
/// (<c>docs/plans/ca-rekey-design.md</c>, section 9.1, roadmap Q1.3), on real keystore files with
/// the signer's journal behind the signer: activation designates the new key (B1, journal
/// operation 6); the next start re-signs the journal keystore with a new checkpoint key, then
/// every keystore file, then promotes the pin (B2); the journal records the change vouched for
/// by both earlier keys (B3). Every row of the dependency table is checked before and after, a
/// start that stops after each write is finished by the next, and archives restored on either
/// side of the move start.
/// </summary>
public sealed class SystemKeyRekeyTests
{
    private const string NewAlgorithm = "ML-DSA-65";

    private static ISigningService Signer(SignerTestWorld world, string journalDirectory)
        => world.Files!.Bootstrap.CreateSigner(world.Files.Directory, world.Files.YamlPath, world.Scopes,
            new DatabaseSignerAuditSink(world.Scopes), NullLogger<InProcessSigningService>.Instance, keyWrapping: null,
            journal: new SignerJournalSettings(journalDirectory, true, "0.0.0-test", new byte[32]));

    private static DbContextOptions<ModularCADbContext> Options(SignerTestWorld world) => new DbContextOptionsBuilder<ModularCADbContext>()
        .UseInMemoryDatabase(world.DatabaseName)
        .ConfigureWarnings(w => w.Ignore(Microsoft.EntityFrameworkCore.Diagnostics.InMemoryEventId.TransactionIgnoredWarning))
        .Options;

    private static CaRekeyService Rekey(SignerTestWorld world, ModularCADbContext db, ISigningService signer)
    {
        var crls = RecordingCrls.Create().AsService;
        var urls = new CaServiceUrlService(db);
        var creation = new CaCreationService(db, crls, urls, null!, null!, new SystemConfig(), NullLogger<CaCreationService>.Instance, signer);
        return new CaRekeyService(db, signer, world.Keystore, urls, crls, creation, NullLogger<CaRekeyService>.Instance) { PendingResumeAfter = TimeSpan.Zero };
    }

    private static void Issue(ISigningService signer, SignerTestKey ca, int serial)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(BigInteger.ValueOf(serial));
        generator.SetIssuerDN(ca.Certificate.SubjectDN);
        generator.SetSubjectDN(new Org.BouncyCastle.Asn1.X509.X509Name($"CN=leaf-{serial}"));
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(1));
        generator.SetPublicKey(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public);
        generator.Generate(new SigningServiceSignatureFactory(signer, ca.Ref, SignatureAlgorithm.ForPublicKey(ca.PublicKey),
            SigningContext.ForCa("system-rekey-test", SigningPurpose.Certificate, ca.CaId!.Value, ca.SpaceId)));
    }

    /// <summary>
    /// A world whose pinned key (<c>ca-rsa</c>) is the system signing CA's: labelled as bootstrap
    /// labels it, an instance root, the instance identifier stored, its key generation recorded.
    /// </summary>
    private static async Task<(SignerTestWorld World, Guid CaId, string Pin)> SystemWorldAsync()
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var system = world["ca-rsa"];
        using var db = world.OpenDb();
        var pin = KeystoreService.GetPinnedSignerSpki(db, KeyRef.DefaultKeystore)!;
        var row = db.CertificateAuthorities.Single(c => c.Id == system.CaId);
        row.Label = PostQuantumReadinessService.SystemSigningCaLabel;
        row.SpaceId = null;
        row.ParentCaId = null;
        // What the issuer back-fill does for what the system key signed, as a re-key requires.
        var subject = db.Certificates.Single(c => c.CertificateId == row.CertificateId).SubjectDN;
        foreach (var issued in db.Certificates.Where(c => c.Issuer == subject && c.IssuerCertificateId == null))
            issued.IssuerCertificateId = row.CertificateId;
        db.Settings.Add(new SettingEntity { Key = ReservedSettingKeys.InstanceId, ValueJson = JsonSerializer.Serialize(pin), Version = 1, Revision = 1 });
        db.SaveChanges();
        await CaCertificateHistory.EnsureInitialRowsAsync(db);
        await CaCertificateHistory.EnsureGenerationRowsAsync(db);
        return (world, system.CaId!.Value, pin);
    }

    /// <summary>Plans, stages and activates the new key through the real service and <paramref name="signer"/>; returns its key id.</summary>
    private static async Task<string> RekeyAndActivateAsync(SignerTestWorld world, ISigningService signer, Guid caId)
    {
        string keyId;
        using (var db = world.OpenDb())
        {
            var rekey = Rekey(world, db, signer);
            var plan = await rekey.PlanAsync(caId, NewAlgorithm, 0, 10, DateTime.UtcNow);
            Assert.True(plan.IsRoot);
            Assert.False(plan.IssueNewWithOld);
            Assert.False(plan.IssueOldWithNew);
            Assert.Contains(plan.Advisories, a => a.Reason == CaRekeyService.SystemKeyMoveAdvisory);
            var staged = await rekey.StageAsync(caId, plan.ToParameters(false, [CaRekeyService.SystemKeyMoveAdvisory]), null, "tester");
            Assert.True(staged.Links == null || staged.Links.Count == 0);
            keyId = staged.Generation.KeyId;
        }
        // Staged, nothing of the system key has moved.
        AssertPins(world, KeystoreService.ComputeSpkiSha256Hex(world["ca-rsa"].Certificate), null);
        using (var db = world.OpenDb())
        {
            var activation = await Rekey(world, db, signer).ActivateAsync(caId, "tester");
            Assert.Empty(activation.Incomplete);
            Assert.Equal(keyId, activation.Active.KeyId);
        }
        return keyId;
    }

    private static List<KeystoreEntryEntity> Rows(SignerTestWorld world)
    {
        using var db = world.OpenDb();
        return db.Keystores.AsNoTracking().OrderBy(k => k.Name).ToList();
    }

    private static void AssertPins(SignerTestWorld world, string pin, string? next)
    {
        foreach (var row in Rows(world))
        {
            Assert.True(string.Equals(pin, row.SigningCaSpkiSha256, StringComparison.OrdinalIgnoreCase), $"{row.Name} is pinned to {row.SigningCaSpkiSha256}.");
            Assert.Equal(next, row.NextSigningCaSpkiSha256);
            Assert.Equal(next == null ? (byte)0x02 : (byte)0x03, row.SigningCaSpkiSha256Mac![0]);
        }
    }

    private static Dictionary<string, byte[]> Files(SignerTestWorld world)
        => Rows(world).Select(r => r.Name).Where(n => File.Exists(world.Files!.Path(n))).ToDictionary(n => n, n => File.ReadAllBytes(world.Files!.Path(n)));

    [Fact]
    public async Task The_system_key_moves_at_the_next_start_and_every_dependency_follows()
    {
        var (world, caId, pin) = await SystemWorldAsync();
        using var sandbox = new JournalSandbox();
        var signer = Signer(world, sandbox.Home);
        Issue(signer, world["ca-ec"], 1);
        var headBefore = sandbox.Verify().Head!;
        AssertPins(world, pin, null);
        Assert.Contains(Rows(world), r => r.Name == KeyRef.JournalKeystore);

        var keyId = await RekeyAndActivateAsync(world, signer, caId);

        // Designated (B1): every row authenticates the next pin beside the current one, the
        // signer recorded the designation, and no file was rewritten.
        var filesDesignated = Files(world);
        AssertPins(world, pin, keyId);
        var designation = Assert.Single(sandbox.Records().Where(r => r.Record.Type == RecordType.KeyOperation)
            .Select(r => KeyOperationPayload.Decode(r.Record.Payload)), p => p.KeyOp == KeyOperationKind.SystemKeyDesignated);
        Assert.Equal(keyId, Convert.ToHexStringLower(designation.CaKey));
        Assert.Equal(pin, Convert.ToHexStringLower(designation.RelatedKey!));
        Issue(signer, world["ca-ec"], 2);
        await ((IAsyncDisposable)signer).DisposeAsync();
        Assert.Equal(filesDesignated.Keys, Files(world).Keys);
        foreach (var (name, bytes) in filesDesignated)
            Assert.Equal(bytes, File.ReadAllBytes(world.Files!.Path(name)));

        // The next start moves it (B2): every file is signed by the new key, every pin is the new key.
        var restarted = world.Restart();
        AssertPins(restarted, keyId, null);
        foreach (var (name, bytes) in filesDesignated)
            Assert.NotEqual(bytes, File.ReadAllBytes(world.Files!.Path(name)));
        using (var db = restarted.OpenDb())
        {
            // The instance identifier is what it was; the system key is the new one.
            Assert.Equal(JsonSerializer.Serialize(pin), db.Settings.Single(s => s.Key == ReservedSettingKeys.InstanceId).ValueJson);
            Assert.Equal(keyId, KeystoreService.GetPinnedSignerSpki(db, KeyRef.DefaultKeystore));
            var system = db.CertificateAuthorities.Single(c => c.Id == caId);
            Assert.Equal(keyId, CaCertificateHistory.KeyIdOf(db.Certificates.Single(c => c.CertificateId == system.CertificateId)));
        }

        // The signer on the moved keystores records the change, vouched for by both earlier keys (B3).
        var again = Signer(restarted, sandbox.Home);
        Issue(again, restarted["ca-ec"], 3);
        await ((IAsyncDisposable)again).DisposeAsync();
        var change = CheckpointKeyChangedPayload.Decode(Assert.Single(sandbox.Records(), r => r.Record.Type == RecordType.CheckpointKeyChanged).Record.Payload);
        Assert.NotNull(change.OldKeySignature);
        Assert.NotNull(change.OldSystemKeySignature);
        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        Assert.Empty(verification.Unvouched);
        var head = verification.Head!;
        Assert.Equal(headBefore.InstanceId, head.InstanceId);
        Assert.Equal(pin, head.InstanceId);
        Assert.Equal(keyId, Convert.ToHexStringLower(head.Key!.SystemKey));
        Assert.NotEqual(headBefore.Key!.Key, head.Key.Key);

        // A second start finds nothing to move and continues the journal with no further change.
        var third = world.Restart();
        AssertPins(third, keyId, null);
        var last = Signer(third, sandbox.Home);
        Issue(last, third["ca-ec"], 4);
        await ((IAsyncDisposable)last).DisposeAsync();
        Assert.Single(sandbox.Records(), r => r.Record.Type == RecordType.CheckpointKeyChanged);
        Assert.Null(sandbox.Verify().Fault);

        // The earlier key is not retired in this version (B5): sealed secrets keep naming it.
        using (var db = third.OpenDb())
        {
            var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => Rekey(third, db, last).PlanRetirementAsync(caId, 1, DateTime.UtcNow));
            Assert.Contains("not retired in this version", refused.Message);
        }
    }

    /// <summary>
    /// A start that stops after each write of the move (the journal keystore, ca-trust,
    /// ca-certs, then the pin's transaction) leaves keystores the next start unlocks, and that
    /// start finishes the move.
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public async Task A_start_that_stops_after_any_write_of_the_move_is_finished_by_the_next(int stopAfter)
    {
        var (world, caId, pin) = await SystemWorldAsync();
        using var sandbox = new JournalSandbox();
        var signer = Signer(world, sandbox.Home);
        var keyId = await RekeyAndActivateAsync(world, signer, caId);
        await ((IAsyncDisposable)signer).DisposeAsync();

        // The first start, stopped after the given write: each write logs once done.
        var writes = 0;
        using (var db = new ModularCADbContext(Options(world)))
        {
            var loaded = StartupKeystoreLoader.LoadAll(world.Files!.Directory, world.Files.YamlPath, db);
            Assert.Throws<ProcessStopped>(() => SystemKeyMoveAtStart.Complete(world.Files.YamlPath, world.Files.Directory, db, loaded.FullCAs, line =>
            {
                if (line.Contains("is signed by the new system key", StringComparison.Ordinal) || line.Contains("The system key moved", StringComparison.Ordinal))
                    if (++writes == stopAfter)
                        throw new ProcessStopped($"after write {stopAfter}");
            }));
        }
        if (stopAfter < 4)
            AssertPins(world, pin, keyId);
        else
            AssertPins(world, keyId, null);

        // The next start unlocks and finishes; the signer on it records a vouched change.
        var restarted = world.Restart();
        AssertPins(restarted, keyId, null);
        var again = Signer(restarted, sandbox.Home);
        Issue(again, restarted["ca-ec"], 1);
        await ((IAsyncDisposable)again).DisposeAsync();
        var verification = sandbox.Verify();
        Assert.Null(verification.Fault);
        Assert.Empty(verification.Unvouched);
        Assert.Equal(keyId, Convert.ToHexStringLower(verification.Head!.Key!.SystemKey));
        Assert.Equal(pin, verification.Head.InstanceId);
        world.Restart();
    }

    /// <summary>
    /// An unlock that is not the signer's start (a backup run beside a live signer) leaves a
    /// designated move alone: it reads every keystore, before the move and part way through it,
    /// and rewrites no file and no pin. The signer's next start completes the move.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(2)]
    public async Task A_maintenance_unlock_reads_the_keystores_during_a_pending_move_and_leaves_the_move_to_the_signers_start(int writesDone)
    {
        var (world, caId, pin) = await SystemWorldAsync();
        using var sandbox = new JournalSandbox();
        var signer = Signer(world, sandbox.Home);
        var keyId = await RekeyAndActivateAsync(world, signer, caId);
        await ((IAsyncDisposable)signer).DisposeAsync();
        var dbOptions = Options(world);
        if (writesDone > 0)
        {
            // A start of the signer that stopped part way: some files are signed by the new key already.
            var writes = 0;
            using var db = new ModularCADbContext(dbOptions);
            var loaded = StartupKeystoreLoader.LoadAll(world.Files!.Directory, world.Files.YamlPath, db);
            Assert.Throws<ProcessStopped>(() => SystemKeyMoveAtStart.Complete(world.Files.YamlPath, world.Files.Directory, db, loaded.FullCAs, line =>
            {
                if (line.Contains("is signed by the new system key", StringComparison.Ordinal) && ++writes == writesDone)
                    throw new ProcessStopped($"after write {writesDone}");
            }));
        }
        var files = Files(world);
        AssertPins(world, pin, keyId);

        var maintenance = SignerBootstrap.Unlock(world.Files!.YamlPath, world.Files.Directory, dbOptions, completeSystemKeyMove: false);

        Assert.True(maintenance.Unlocked);
        Assert.NotEmpty(maintenance.Certificates.GetSigners());
        AssertPins(world, pin, keyId);
        foreach (var (name, bytes) in files)
            Assert.Equal(bytes, File.ReadAllBytes(world.Files.Path(name)));

        AssertPins(world.Restart(), keyId, null);
    }

    /// <summary>
    /// The node stops after activation and before the designation: the CA's new key is active
    /// and nothing is designated, the keystores stay on the earlier key, the instance starts,
    /// and reconcile designates it.
    /// </summary>
    [Fact]
    public async Task A_stop_before_the_designation_is_completed_by_reconcile()
    {
        var (world, caId, pin) = await SystemWorldAsync();
        using var sandbox = new JournalSandbox();
        var signer = Signer(world, sandbox.Home);
        var stopping = StoppingSigner.Over(signer, nameof(ISigningService.DesignateSystemKeyAsync), after: false);
        string keyId;
        using (var db = world.OpenDb())
        {
            var rekey = Rekey(world, db, stopping);
            var plan = await rekey.PlanAsync(caId, NewAlgorithm, 0, 10, DateTime.UtcNow);
            keyId = (await rekey.StageAsync(caId, plan.ToParameters(false, [CaRekeyService.SystemKeyMoveAdvisory]), null, "tester")).Generation.KeyId;
            await Assert.ThrowsAsync<ProcessStopped>(() => Rekey(world, db, stopping).ActivateAsync(caId, "tester"));
        }
        AssertPins(world, pin, null);
        await ((IAsyncDisposable)signer).DisposeAsync();
        var restarted = world.Restart();
        AssertPins(restarted, pin, null);

        var again = Signer(restarted, sandbox.Home);
        using (var db = restarted.OpenDb())
        {
            var reconciled = await Rekey(restarted, db, again).ReconcileAsync(caId, "tester");
            Assert.Empty(reconciled.Incomplete);
            Assert.True(reconciled.Changed);
        }
        AssertPins(restarted, pin, keyId);
        using (var db = restarted.OpenDb())
            Assert.False((await Rekey(restarted, db, again).ReconcileAsync(caId, "tester")).Changed);
        await ((IAsyncDisposable)again).DisposeAsync();
        AssertPins(world.Restart(), keyId, null);
    }

    /// <summary>
    /// What the signer refuses: a designation outside a ceremony's purpose, of a key that is not
    /// the system signing CA's, and a second re-key of the system signing CA while the move waits
    /// for the restart.
    /// </summary>
    [Fact]
    public async Task The_signer_refuses_a_designation_it_cannot_vouch_for_and_a_second_rekey_waits_for_the_move()
    {
        var (world, caId, pin) = await SystemWorldAsync();
        using var sandbox = new JournalSandbox();
        var signer = Signer(world, sandbox.Home);
        var ec = world["ca-ec"];

        // Not a ceremony.
        var notCeremony = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.DesignateSystemKeyAsync(world["ca-rsa"].Ref,
            SigningContext.ForCa("system-rekey-test", SigningPurpose.Certificate, caId, null)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, notCeremony.Reason);
        // Another CA's key.
        await Assert.ThrowsAsync<SigningRefusedException>(() => signer.DesignateSystemKeyAsync(ec.Ref,
            SigningContext.ForCa("system-rekey-test", SigningPurpose.Ceremony, ec.CaId!.Value, ec.SpaceId)));
        // The key already pinned.
        Assert.Equal(SystemKeyDesignationOutcome.AlreadyMoved, await signer.DesignateSystemKeyAsync(world["ca-rsa"].Ref,
            SigningContext.ForCa("system-rekey-test", SigningPurpose.Ceremony, caId, null)));
        AssertPins(world, pin, null);

        var keyId = await RekeyAndActivateAsync(world, signer, caId);
        using (var db = world.OpenDb())
        {
            var waiting = await Assert.ThrowsAsync<ResourceConflictException>(() => Rekey(world, db, signer).PlanAsync(caId, "ECDSA", 384, 10, DateTime.UtcNow));
            Assert.Equal(ErrorCodes.CaRekeyInProgress, waiting.Code);
        }
        await ((IAsyncDisposable)signer).DisposeAsync();
        AssertPins(world.Restart(), keyId, null);
    }

    /// <summary>
    /// Archives restored on either side of the move, the keystore files and the <c>Keystores</c>
    /// rows together as a restore puts them back (the rest of the database is left as it is,
    /// which a full restore would also take back): one taken after activation and before the restart is moved by the
    /// next start; one taken before the re-key starts on the earlier key with nothing to move.
    /// </summary>
    [Fact]
    public async Task Archives_from_either_side_of_the_move_start()
    {
        var (world, caId, pin) = await SystemWorldAsync();
        using var sandbox = new JournalSandbox();
        var signer = Signer(world, sandbox.Home);
        Issue(signer, world["ca-ec"], 1);
        var beforeRekey = Snapshot(world);
        var keyId = await RekeyAndActivateAsync(world, signer, caId);
        await ((IAsyncDisposable)signer).DisposeAsync();
        var designated = Snapshot(world);

        AssertPins(world.Restart(), keyId, null);

        // Taken between activation and the restart, restored after the move: the next start moves it again.
        Restore(world, designated);
        AssertPins(world, pin, keyId);
        AssertPins(world.Restart(), keyId, null);

        // Taken before the re-key, restored after the move: the earlier key is the system key and nothing moves.
        Restore(world, beforeRekey);
        AssertPins(world, pin, null);
        var back = world.Restart();
        AssertPins(back, pin, null);
        using (var db = back.OpenDb())
            Assert.Equal(pin, KeystoreService.GetPinnedSignerSpki(db, KeyRef.DefaultKeystore));
    }

    /// <summary>
    /// The next pin counts only under the version 3 MAC that covers it: one written into a
    /// version 2 row, one changed after the designation, and one removed from a version 3 row
    /// each make the row read as altered, and the signer does not start.
    /// </summary>
    [Theory]
    [InlineData("stray")]
    [InlineData("changed")]
    [InlineData("removed")]
    public void A_next_pin_its_mac_does_not_cover_is_refused_as_altered(string how)
    {
        var world = SignerTestWorld.CreateWithKeystoreFiles();
        var other = KeystoreService.ComputeSpkiSha256Hex(world["ca-ec"].Certificate);
        using (var db = world.OpenDb())
        {
            if (how != "stray")
                Assert.Equal(NextSignerDesignation.Designated, KeystoreService.DesignateNextSigner(db, world.Files!.YamlPath, world.Files.Directory,
                    KeystoreService.GetPinnedSignerSpki(db, KeyRef.DefaultKeystore)!, other));
            db.ChangeTracker.Clear();
            var row = db.Keystores.Single(k => k.Name == KeyRef.TrustKeystore);
            row.NextSigningCaSpkiSha256 = how switch
            {
                "stray" => other,
                "changed" => new string('e', 64),
                _ => null,
            };
            db.SaveChanges();
        }
        Assert.ThrowsAny<System.Security.SecurityException>(() => world.Restart());
    }

    private sealed record Archive(Dictionary<string, byte[]> Files, List<KeystoreEntryEntity> Rows);

    private static Archive Snapshot(SignerTestWorld world) => new(Files(world), Rows(world));

    private static void Restore(SignerTestWorld world, Archive archive)
    {
        foreach (var name in Directory.GetFiles(world.Files!.Directory, "*.keystore").Select(Path.GetFileName))
            if (!archive.Files.ContainsKey(name!))
                File.Delete(world.Files.Path(name!));
        foreach (var (name, bytes) in archive.Files)
            File.WriteAllBytes(world.Files.Path(name), bytes);
        using var db = world.OpenDb();
        db.Keystores.RemoveRange(db.Keystores);
        db.SaveChanges();
        db.Keystores.AddRange(archive.Rows);
        db.SaveChanges();
    }
}
