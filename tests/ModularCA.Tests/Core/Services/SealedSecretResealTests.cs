using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Settings;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The start-time re-seal of the secrets kept behind the signer (<see cref="SealedSecretReseal"/>)
/// over the real in-process signer and the real settings store: secrets as a build up to 0.4.6
/// sealed them are read at a start as they always were, then sealed again under the passphrase
/// and the system key together and still open to the same value; a second pass changes nothing;
/// a pass that stops is resumed; and a secret that cannot be re-sealed is left, counted and
/// reported without stopping the rest. Nothing a pass logs or audits holds a secret.
/// </summary>
public sealed class SealedSecretResealTests : IDisposable
{
    private const string JwtSecret = "jwt-signing-secret-that-must-never-be-logged-0123456789abcdef";
    private const string MailPassword = "the-mail-relay-password-0123456789";
    private static readonly SettingsActor Upgrade = new(null, "upgrade-test");
    private static readonly IReadOnlySet<string> NoEnvironment = new HashSet<string>();

    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"mca-reseal-{Guid.NewGuid():N}");

    public SealedSecretResealTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { }
    }

    private sealed class Lines<T> : ILogger<T>
    {
        public List<(LogLevel Level, string Text)> All { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            lock (All)
                All.Add((logLevel, formatter(state, exception) + (exception == null ? string.Empty : " " + exception)));
        }
    }

    /// <summary>A world, the signer of the upgraded node over it, and what a pass and the signer logged and audited.</summary>
    private sealed class Bench
    {
        public SignerTestWorld World { get; } = SignerTestWorld.Create();
        public RecordingAuditService Audit { get; } = new();
        public Lines<SealedSecretReseal> Log { get; } = new();
        public Lines<InProcessSigningService> SignerLog { get; } = new();
        public ISigningService Signer { get; }

        /// <summary>The signer of a build up to 0.4.6: the same keys, no secondary passphrase, so what it seals is a legacy envelope.</summary>
        public ISigningService Before { get; }

        public Bench()
        {
            Signer = Make(SignerTestWorld.KeyWrapping);
            Before = Make(null);
        }

        public InProcessSigningService Make(ModularCA.Shared.Interfaces.IKeyWrappingPassphraseProvider? passphrase, bool unlocked = true)
            => new(World.Keystore, World.Scopes, new DatabaseSignerAuditSink(World.Scopes), World.Persistence, SignerLog, unlocked: unlocked, keyWrapping: passphrase);

        public SettingsStore Store(ISigningService signer)
            => new(World.OpenDb(), Audit, signer, NullLogger<SettingsStore>.Instance);

        public async Task<SealedSecretResealReport> RunAsync(ISigningService? signer = null, int batchSize = SealedSecretReseal.DefaultBatchSize, CancellationToken cancellationToken = default)
        {
            await using var db = World.OpenDb();
            return await new SealedSecretReseal(db, signer ?? Signer, Audit, Log, batchSize).RunAsync(cancellationToken);
        }

        /// <summary>The secret settings as the earlier build stored them, with the settings marked as moved to the database.</summary>
        public async Task SeedSettingsAsync()
        {
            await Store(Before).MarkImportedAsync("upgrade-test");
            await Store(Before).WriteAsync(new SettingsChange
            {
                Set = new Dictionary<string, JsonNode?>
                {
                    ["JWT_Secret"] = JsonValue.Create(JwtSecret),
                    ["Email_Password"] = JsonValue.Create(MailPassword),
                },
                Actor = Upgrade, Source = SettingsSource.Import,
            });
        }

        /// <summary>An enrollment token whose CMP shared secret the earlier build sealed. Returns its id.</summary>
        public async Task<Guid> SeedCmpAsync(string secret, ISigningService? sealedBy = null)
        {
            var envelope = await (sealedBy ?? Before).WrapSecretAsync(SecretKind.CmpSharedSecret, Encoding.UTF8.GetBytes(secret),
                new SigningContext("enrollment-token-service", SigningPurpose.Cmp, null, null));
            var row = new EnrollmentTokenEntity
            {
                Token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)), CmpSecretWrapped = Convert.ToBase64String(envelope),
                CmpReferenceValue = $"ref-{Guid.NewGuid():N}", ExpiresAt = DateTime.UtcNow.AddDays(1),
            };
            await using var db = World.OpenDb();
            db.EnrollmentTokens.Add(row);
            await db.SaveChangesAsync();
            return row.Id;
        }

        public SettingSecretEntity Setting(string key)
        {
            using var db = World.OpenDb();
            return db.SettingsSecrets.AsNoTracking().Single(s => s.Key == key);
        }

        public byte[] Cmp(Guid id)
        {
            using var db = World.OpenDb();
            return Convert.FromBase64String(db.EnrollmentTokens.AsNoTracking().Single(t => t.Id == id).CmpSecretWrapped!);
        }

        public void ChangeCmp(Guid id, string text)
        {
            using var db = World.OpenDb();
            db.EnrollmentTokens.Single(t => t.Id == id).CmpSecretWrapped = text;
            db.SaveChanges();
        }

        public Task<byte[]> OpenCmpAsync(Guid id)
            => Signer.UnwrapSecretAsync(Cmp(id), new SigningContext("cmp", SigningPurpose.Cmp, null, null));

        public List<SignerAuditEntity> SignerAudit()
        {
            using var db = World.OpenDb();
            return db.SignerAudit.AsNoTracking().OrderBy(r => r.At).ToList();
        }

        /// <summary>Every sealed blob in the database, by where it is kept.</summary>
        public Dictionary<string, string> Snapshot()
        {
            using var db = World.OpenDb();
            return db.SettingsSecrets.AsNoTracking().ToList().ToDictionary(s => "setting:" + s.Key, s => Convert.ToHexString(s.Value ?? []))
                .Concat(db.EnrollmentTokens.AsNoTracking().Where(t => t.CmpSecretWrapped != null).ToList()
                    .ToDictionary(t => "cmp:" + t.Id, t => t.CmpSecretWrapped!))
                .ToDictionary(p => p.Key, p => p.Value);
        }

        /// <summary>Everything a pass and the signers wrote down: both logs, the node's audit details and the signer's audit rows.</summary>
        public string Recorded()
            => string.Join("\n", Log.All.Select(l => l.Text))
               + "\n" + string.Join("\n", SignerLog.All.Select(l => l.Text))
               + "\n" + JsonSerializer.Serialize(Audit.Entries.Select(e => new { e.Action, e.TargetId, e.Details }))
               + "\n" + string.Join("\n", SignerAudit().Select(r => $"{r.Operation}|{r.Outcome}|{r.Reason}|{r.Summary}|{r.DataHash}|{r.WrappingKeyId}|{r.SecretKind}"));
    }

    private static JsonElement Details(object? details) => JsonSerializer.SerializeToElement(details);

    private static byte Version(byte[] envelope) => envelope[4];

    private async Task<SystemConfig> StartAsync(Bench bench, ISigningService signer)
    {
        var config = new SystemConfig();
        var path = Path.Combine(_dir, $"config-{Guid.NewGuid():N}.yaml");
        var report = await SettingsRuntime.StartAsync(bench.Store(signer), config, new SettingsPersistence(config, new EnvVarConfigOverlay(), path),
            NoEnvironment, mayMove: true, withSecrets: true);
        Assert.Empty(report.SecretProblems ?? []);
        return config;
    }

    /// <summary>
    /// The upgrade as an install lives it: the settings step of the first start on the new
    /// build reads the secrets from their legacy envelopes, so the node has its JWT secret and
    /// serves; the pass, which runs after, leaves every secret in a version 3 envelope; and the
    /// start after that reads the same values from those.
    /// </summary>
    [Fact]
    public async Task An_install_with_legacy_secrets_starts_on_them_and_ends_with_version_3_secrets_of_the_same_value()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        var token = await bench.SeedCmpAsync("a-cmp-shared-secret-0123456789abcdef");
        var jwtBefore = bench.Setting("JWT_Secret");
        var mailBefore = bench.Setting("Email_Password");
        Assert.Equal(WrappedSecretEnvelope.Version2, Version(jwtBefore.Value!));
        Assert.Equal(WrappedSecretEnvelope.Version1, Version(bench.Cmp(token)));
        var historyBefore = await bench.Store(bench.Signer).HistoryAsync("JWT_Secret");
        var revisionBefore = (await bench.Store(bench.Signer).LoadAsync()).Revision;

        // The first start on the new build: the secrets are read before anything is re-sealed.
        var started = await StartAsync(bench, bench.Signer);
        Assert.Equal(JwtSecret, started.JWT.Secret);
        Assert.Equal(MailPassword, started.Email.Password);
        Assert.Equal(jwtBefore.Value, bench.Setting("JWT_Secret").Value);

        var report = await bench.RunAsync();

        Assert.Equal(3, report.Resealed);
        Assert.Empty(report.Left);
        Assert.Equal((0, 0, 0), (report.AwaitingSettings, report.AwaitingCmpSecrets, report.Awaiting));
        Assert.False(report.RunAgain);
        var jwtAfter = bench.Setting("JWT_Secret");
        Assert.Equal(WrappedSecretEnvelope.Version3, Version(jwtAfter.Value!));
        Assert.Equal(WrappedSecretEnvelope.Version3, Version(bench.Setting("Email_Password").Value!));
        Assert.Equal(WrappedSecretEnvelope.Version3, Version(bench.Cmp(token)));
        Assert.True(WrappedSecretEnvelope.TryRead(jwtAfter.Value, out var header));
        Assert.Equal((SecretKind.SettingSecret, "setting:JWT_Secret"), (header.Kind, header.Binding));

        // The value did not change, so the setting keeps its version, its revision and its history.
        Assert.Equal((jwtBefore.Version, jwtBefore.Revision, jwtBefore.UpdatedAt, jwtBefore.ActorName, jwtBefore.Source),
            (jwtAfter.Version, jwtAfter.Revision, jwtAfter.UpdatedAt, jwtAfter.ActorName, jwtAfter.Source));
        Assert.Equal(revisionBefore, (await bench.Store(bench.Signer).LoadAsync()).Revision);
        Assert.Equal(historyBefore, await bench.Store(bench.Signer).HistoryAsync("JWT_Secret"));

        // The system key alone opened what was there before and opens nothing that is there now.
        var systemKey = bench.World["ca-rsa"].PrivateKeyPkcs8;
        Assert.Equal($"\"{JwtSecret}\"", Encoding.UTF8.GetString(LegacySealedSecret.Open(jwtBefore.Value!, systemKey)));
        Assert.ThrowsAny<CryptographicException>(() => LegacySealedSecret.Open(jwtAfter.Value!, systemKey));
        Assert.ThrowsAny<CryptographicException>(() => LegacySealedSecret.Open(bench.Cmp(token), systemKey));

        // The next start, and the CMP path, read the same secrets from the new envelopes.
        var restarted = await StartAsync(bench, bench.Signer);
        Assert.Equal(JwtSecret, restarted.JWT.Secret);
        Assert.Equal(MailPassword, restarted.Email.Password);
        Assert.Equal("a-cmp-shared-secret-0123456789abcdef", Encoding.UTF8.GetString(await bench.OpenCmpAsync(token)));

        // What the signer recorded ties each old envelope to the new one; what the node recorded is counts.
        var reseals = bench.SignerAudit().Where(r => r.Operation == "ResealSecret").ToList();
        Assert.Equal(3, reseals.Count);
        var jwtRow = Assert.Single(reseals, r => r.DataHash == Convert.ToHexStringLower(SHA256.HashData(jwtBefore.Value!)));
        Assert.Contains($"\"sealed\":\"{Convert.ToHexStringLower(SHA256.HashData(jwtAfter.Value!))}\"", jwtRow.Summary);
        Assert.Equal(historyBefore[0].SecretDigest, jwtRow.DataHash);
        var audited = Assert.Single(bench.Audit.Entries, e => e.Action == AuditActionType.SealedSecretResealRun);
        var details = Details(audited.Details);
        Assert.Equal(3, details.GetProperty("Resealed").GetInt32());
        Assert.Equal(0, details.GetProperty("AwaitingSettings").GetInt32());
        Assert.Equal(0, details.GetProperty("AwaitingCmpSecrets").GetInt32());
        Assert.Equal(3, details.GetProperty("EnvelopeVersion").GetInt32());
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Information
            && l.Text == "Sealed secrets: 3 sealed again under the keystore's secondary passphrase and the system key together, 0 left as they are.");
        Assert.Contains(bench.Log.All, l => l.Text == "Sealed secrets: every secret the database holds sealed is under the current seal.");
        Assert.DoesNotContain(bench.Log.All, l => l.Level >= LogLevel.Warning);
    }

    /// <summary>
    /// The ACME external account binding keys under the real signer: one a build before 0.4.7 kept
    /// in the clear is sealed under the current seal, one in a legacy envelope is sealed again, and
    /// both open to the same key under the ACME purpose and under no other. No key is written down.
    /// </summary>
    [Fact]
    public async Task Eab_keys_in_the_clear_or_in_a_legacy_envelope_end_under_the_current_seal_with_the_same_key()
    {
        var bench = new Bench();
        var clear = RandomNumberGenerator.GetBytes(32);
        var legacy = RandomNumberGenerator.GetBytes(32);
        var legacyId = Guid.NewGuid();
        await using (var db = bench.World.OpenDb())
        {
            db.AcmeEabKeys.AddRange(
                new AcmeEabKeyEntity { KeyId = "eab-clear", HmacKey = ModularCA.Core.Services.Acme.AcmeEabKeyMaterial.Base64UrlEncode(clear) },
                new AcmeEabKeyEntity { Id = legacyId, KeyId = "eab-legacy", HmacKeyWrapped = await ModularCA.Core.Services.Acme.AcmeEabKeyMaterial.SealAsync(bench.Before, legacy, legacyId, null, null) });
            await db.SaveChangesAsync();
        }

        var report = await bench.RunAsync();

        Assert.Equal(2, report.Resealed);
        Assert.Equal(0, report.AwaitingEabKeys);
        Assert.Empty(report.Left);
        List<AcmeEabKeyEntity> keys;
        await using (var db = bench.World.OpenDb())
            keys = await db.AcmeEabKeys.AsNoTracking().OrderBy(k => k.KeyId).ToListAsync();
        foreach (var (key, expected) in keys.Zip(new[] { clear, legacy }))
        {
            Assert.Null(key.HmacKey);
            var envelope = Convert.FromBase64String(key.HmacKeyWrapped!);
            Assert.Equal(WrappedSecretEnvelope.CurrentVersion, Version(envelope));
            Assert.Equal(expected, await ModularCA.Core.Services.Acme.AcmeEabKeyMaterial.OpenAsync(bench.Signer, key, null));
            var refused = await Assert.ThrowsAsync<SigningRefusedException>(() =>
                bench.Signer.UnwrapBoundSecretAsync(envelope, ModularCA.Core.Services.Acme.AcmeEabKeyMaterial.Binding(key.Id), new SigningContext("cmp", SigningPurpose.Cmp, null, null)));
            Assert.Equal(SigningRefusalReason.PurposeNotPermitted, refused.Reason);
        }

        // An envelope copied to another key's row does not open there.
        var moved = new AcmeEabKeyEntity { Id = keys[1].Id, KeyId = "eab-moved", HmacKeyWrapped = keys[0].HmacKeyWrapped };
        await Assert.ThrowsAsync<SigningRefusedException>(() => ModularCA.Core.Services.Acme.AcmeEabKeyMaterial.OpenAsync(bench.Signer, moved, null));

        var recorded = bench.Recorded();
        Assert.DoesNotContain(ModularCA.Core.Services.Acme.AcmeEabKeyMaterial.Base64UrlEncode(clear), recorded);
        Assert.DoesNotContain(Convert.ToHexString(clear), recorded);
    }

    [Fact]
    public async Task A_second_pass_changes_nothing_and_asks_the_signer_nothing()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        await bench.SeedCmpAsync("first-cmp-secret-0123456789");
        Assert.Equal(3, (await bench.RunAsync()).Resealed);
        var after = bench.Snapshot();
        var signerRows = bench.SignerAudit().Count;
        var audited = bench.Audit.Entries.Count;
        bench.Log.All.Clear();

        var again = await bench.RunAsync();

        Assert.Equal(SealedSecretResealReport.Nothing, again);
        Assert.Equal(after, bench.Snapshot());
        Assert.Equal(signerRows, bench.SignerAudit().Count);
        Assert.Equal(audited, bench.Audit.Entries.Count);
        Assert.Equal("Sealed secrets: none awaits a re-seal.", Assert.Single(bench.Log.All).Text);
    }

    /// <summary>A restore of an older backup brings a legacy envelope back; the pass at the start after it seals it again.</summary>
    [Fact]
    public async Task A_legacy_envelope_a_restore_brings_back_is_resealed_at_the_next_start()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        var original = bench.Setting("JWT_Secret").Value!;
        await bench.RunAsync();
        using (var db = bench.World.OpenDb())
        {
            db.SettingsSecrets.Single(s => s.Key == "JWT_Secret").Value = original;
            db.SaveChanges();
        }

        var report = await bench.RunAsync();

        Assert.Equal(1, report.Resealed);
        Assert.Equal(WrappedSecretEnvelope.Version3, Version(bench.Setting("JWT_Secret").Value!));
        Assert.Equal(JwtSecret, (await StartAsync(bench, bench.Signer)).JWT.Secret);
    }

    /// <summary>A signer that serves a number of re-seals and then answers what the test says, for a pass that stops midway.</summary>
    public class StoppingSigner : DispatchProxy
    {
        private ISigningService _inner = null!;
        private int _left;
        private Func<Task<ResealedSecret>> _then = null!;

        /// <summary>How many re-seals were asked for.</summary>
        public int Asked;

        /// <summary>A signer over <paramref name="inner"/> that answers every re-seal after the first <paramref name="serve"/> with <paramref name="then"/>.</summary>
        public static (ISigningService Signer, StoppingSigner Proxy) Over(ISigningService inner, int serve, Func<Task<ResealedSecret>> then)
        {
            var proxy = Create<ISigningService, StoppingSigner>();
            var self = (StoppingSigner)(object)proxy;
            (self._inner, self._left, self._then) = (inner, serve, then);
            return (proxy, self);
        }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(ISigningService.ResealSecretAsync))
                return targetMethod.Invoke(_inner, args);
            Asked++;
            return _left-- <= 0 ? _then() : targetMethod.Invoke(_inner, args);
        }
    }

    [Fact]
    public async Task A_pass_that_is_interrupted_is_resumed_by_the_next()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        var tokens = new List<Guid>();
        for (var i = 0; i < 5; i++)
            tokens.Add(await bench.SeedCmpAsync($"cmp-secret-{i}-0123456789abcdef"));
        using var stop = new CancellationTokenSource();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => bench.RunAsync(batchSize: 2, cancellationToken: stop.Token, signer: StoppingSigner.Over(bench.Signer, serve: 4, () =>
            {
                stop.Cancel();
                return Task.FromCanceled<ResealedSecret>(stop.Token);
            }).Signer));

        // Two settings and two tokens were done; three tokens were not reached and are as they were.
        Assert.Equal(WrappedSecretEnvelope.Version3, Version(bench.Setting("JWT_Secret").Value!));
        Assert.Equal(WrappedSecretEnvelope.Version3, Version(bench.Setting("Email_Password").Value!));
        Assert.Equal(2, tokens.Count(id => Version(bench.Cmp(id)) == WrappedSecretEnvelope.Version3));
        Assert.Equal(3, tokens.Count(id => Version(bench.Cmp(id)) == WrappedSecretEnvelope.Version1));

        var resumed = await bench.RunAsync(batchSize: 2);

        Assert.Equal(3, resumed.Resealed);
        Assert.Equal(0, resumed.Awaiting);
        for (var i = 0; i < tokens.Count; i++)
        {
            Assert.Equal(WrappedSecretEnvelope.Version3, Version(bench.Cmp(tokens[i])));
            Assert.Equal($"cmp-secret-{i}-0123456789abcdef", Encoding.UTF8.GetString(await bench.OpenCmpAsync(tokens[i])));
        }
    }

    [Fact]
    public async Task A_signer_that_goes_away_stops_the_pass_which_is_to_be_run_again()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        await bench.SeedCmpAsync("cmp-secret-0123456789abcdef");

        var report = await bench.RunAsync(signer: StoppingSigner.Over(bench.Signer, serve: 1,
            () => Task.FromException<ResealedSecret>(new SigningRefusedException(SigningRefusalReason.SignerUnavailable, "The signer is unreachable."))).Signer);

        Assert.Equal(1, report.Resealed);
        Assert.True(report.WaitingOnSigner);
        Assert.True(report.RunAgain);
        Assert.Equal((1, 1), (report.AwaitingSettings, report.AwaitingCmpSecrets));
        Assert.Empty(report.Left);
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text == "Sealed secrets: 2 secret(s) await the re-seal and the signer cannot be reached; the pass runs again when it answers.");

        Assert.Equal(2, (await bench.RunAsync()).Resealed);
    }

    [Fact]
    public async Task A_locked_signer_is_asked_for_nothing_and_the_pass_is_to_be_run_again()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        var before = bench.Snapshot();
        var signerRows = bench.SignerAudit().Count;
        bench.Audit.Entries.Clear();

        var report = await bench.RunAsync(signer: bench.Make(SignerTestWorld.KeyWrapping, unlocked: false));

        Assert.True(report.WaitingOnSigner);
        Assert.Equal("the signer is locked", report.SignerState);
        Assert.Equal(0, report.Examined);
        Assert.Equal(2, report.Awaiting);
        Assert.Equal(before, bench.Snapshot());
        Assert.Equal(signerRows, bench.SignerAudit().Count);
        Assert.Empty(bench.Audit.Entries);
    }

    /// <summary>
    /// A setting whose envelope does not authenticate, a setting's envelope copied to another
    /// setting's row, a CMP secret sealed under a key the keystore no longer holds, and one
    /// whose stored text is not base64: each is left byte for byte, counted under its reason
    /// and reported, and the good secrets beside them are re-sealed.
    /// </summary>
    [Fact]
    public async Task A_secret_that_does_not_open_is_left_counted_and_reported_and_the_rest_are_resealed()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        var good = await bench.SeedCmpAsync("the-good-cmp-secret-0123456789");
        var orphaned = await bench.SeedCmpAsync("the-orphaned-cmp-secret-0123456789");
        var garbled = await bench.SeedCmpAsync("the-garbled-cmp-secret-0123456789");
        using (var db = bench.World.OpenDb())
        {
            var jwt = db.SettingsSecrets.Single(s => s.Key == "JWT_Secret");
            var mail = db.SettingsSecrets.Single(s => s.Key == "Email_Password");
            // The mail password's row now holds the JWT secret's envelope, and the JWT secret's own is damaged.
            var damaged = (byte[])jwt.Value!.Clone();
            damaged[^5] ^= 0x01;
            mail.Value = (byte[])jwt.Value.Clone();
            jwt.Value = damaged;
            db.SettingsSecrets.Add(new SettingSecretEntity
            {
                Key = "LdapAuth_BindPassword", Kind = "wrapped",
                Value = await bench.Before.WrapBoundSecretAsync(SecretKind.SettingSecret, "setting:LdapAuth_BindPassword",
                    "\"the-ldap-bind-password\""u8.ToArray(), new SigningContext("settings-store", SigningPurpose.Configuration, null, null)),
            });
            db.SaveChanges();
        }
        var orphanedEnvelope = bench.Cmp(orphaned);
        RandomNumberGenerator.Fill(orphanedEnvelope.AsSpan(6, WrappedSecretEnvelope.KeyIdLength));
        bench.ChangeCmp(orphaned, Convert.ToBase64String(orphanedEnvelope));
        bench.ChangeCmp(garbled, Convert.ToBase64String(bench.Cmp(garbled))[..40] + "*not-base64*");
        var before = bench.Snapshot();

        var report = await bench.RunAsync();

        Assert.Equal(2, report.Resealed);
        Assert.Equal(2, report.Left[nameof(SigningRefusalReason.IntegrityFailure)]);
        Assert.Equal(1, report.Left[nameof(SigningRefusalReason.UnknownKey)]);
        Assert.Equal(1, report.Left[SealedSecretResealReport.Unreadable]);
        Assert.Equal((2, 2), (report.AwaitingSettings, report.AwaitingCmpSecrets));
        Assert.False(report.RunAgain);
        var after = bench.Snapshot();
        foreach (var left in new[] { "setting:JWT_Secret", "setting:Email_Password", "cmp:" + orphaned, "cmp:" + garbled })
            Assert.Equal(before[left], after[left]);
        Assert.Equal(WrappedSecretEnvelope.Version3, Version(bench.Setting("LdapAuth_BindPassword").Value!));
        Assert.Equal("the-good-cmp-secret-0123456789", Encoding.UTF8.GetString(await bench.OpenCmpAsync(good)));

        Assert.Equal(new[] { "cmp-token:" + garbled.ToString("D"), "cmp-token:" + orphaned.ToString("D"), "setting:Email_Password", "setting:JWT_Secret" }.Order(StringComparer.Ordinal),
            report.Examples.Select(e => e.Where).Order(StringComparer.Ordinal));
        Assert.Contains("wrapped for another place", report.Examples.Single(e => e.Where == "setting:Email_Password").Detail);
        Assert.Contains("does not authenticate", report.Examples.Single(e => e.Where == "setting:JWT_Secret").Detail);
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text.StartsWith("Sealed secrets: 2 left as they are because they do not open, or are not in the place they were sealed for. The first: setting:", StringComparison.Ordinal));
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning && l.Text ==
            "Sealed secrets: 4 secret(s) are still sealed under the system key alone (2 secret setting(s), 2 CMP shared secret(s)). "
            + "Whoever can compute that key from its certificate, which is in the database, can open them.");
        var details = Details(Assert.Single(bench.Audit.Entries, e => e.Action == AuditActionType.SealedSecretResealRun).Details);
        Assert.Equal(2, details.GetProperty("Left").GetProperty(nameof(SigningRefusalReason.IntegrityFailure)).GetInt32());
        Assert.Equal(2, details.GetProperty("AwaitingSettings").GetInt32());

        // The next start finds the same four and leaves them again.
        var again = await bench.RunAsync();
        Assert.Equal(0, again.Resealed);
        Assert.Equal(4, again.Left.Values.Sum());
        Assert.Equal(after, bench.Snapshot());
    }

    /// <summary>
    /// A signer that has no secondary passphrase keeps sealing as before. The pass says so at
    /// every start, with the count, and the count is in the readiness answer.
    /// </summary>
    [Fact]
    public async Task A_signer_with_no_passphrase_leaves_every_secret_and_the_start_says_they_rest_on_the_system_key_alone()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        await bench.SeedCmpAsync("cmp-secret-0123456789abcdef");
        var before = bench.Snapshot();

        var report = await bench.RunAsync(signer: bench.Before);

        Assert.Equal(0, report.Resealed);
        Assert.Equal(3, report.Left[nameof(SigningRefusalReason.OperationUnsupported)]);
        Assert.Contains("no keystore secondary passphrase", report.Examples[0].Detail);
        Assert.Equal((2, 1), (report.AwaitingSettings, report.AwaitingCmpSecrets));
        Assert.False(report.RunAgain);
        Assert.Equal(before, bench.Snapshot());
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning && l.Text ==
            "Sealed secrets: 3 secret(s) are still sealed under the system key alone (2 secret setting(s), 1 CMP shared secret(s)). "
            + "Whoever can compute that key from its certificate, which is in the database, can open them.");
        Assert.Contains(bench.SignerLog.All, l => l.Level == LogLevel.Warning && l.Text.Contains("rest on the system key alone"));

        async Task<(Microsoft.Extensions.Diagnostics.HealthChecks.HealthStatus Status, JsonElement Sealed)> ReadinessAsync()
        {
            await using var db = bench.World.OpenDb();
            var check = (Microsoft.Extensions.Diagnostics.HealthChecks.IHealthCheck)Activator.CreateInstance(
                ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.ModularCAHealthCheck"),
                db, bench.World.Keystore, bench.Signer, new ApiCertificateProvider(), new SystemConfig(), null, null, null, null)!;
            var result = await check.CheckHealthAsync(new Microsoft.Extensions.Diagnostics.HealthChecks.HealthCheckContext());
            return (result.Status, JsonSerializer.SerializeToElement(result.Data["sealedSecrets"]));
        }

        var (statusBefore, awaiting) = await ReadinessAsync();
        Assert.Equal(3, awaiting.GetProperty("awaitingReseal").GetInt32());
        Assert.Equal(2, awaiting.GetProperty("settings").GetInt32());
        Assert.Equal(1, awaiting.GetProperty("cmpSecrets").GetInt32());

        // The same install once its signer has the passphrase.
        Assert.Equal(3, (await bench.RunAsync()).Resealed);
        var (statusAfter, none) = await ReadinessAsync();
        Assert.Equal(0, none.GetProperty("awaitingReseal").GetInt32());
        Assert.Equal(statusBefore, statusAfter);
    }

    /// <summary>A signer from before the re-seal, as the node sees one: the call is answered as the default interface member answers it.</summary>
    [Fact]
    public async Task A_signer_that_predates_the_reseal_is_asked_for_one_batch_and_the_node_goes_on_reading_its_secrets()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        for (var i = 0; i < 7; i++)
            await bench.SeedCmpAsync($"cmp-secret-{i}-0123456789abcdef");
        var before = bench.Snapshot();
        var (older, proxy) = StoppingSigner.Over(bench.Before, serve: 0, () => Task.FromException<ResealedSecret>(
            new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The signer predates the re-seal of secrets. Upgrade the signer; the secrets stay as they are until then.")));

        // The node starts on the older signer as it always did.
        Assert.Equal(JwtSecret, (await StartAsync(bench, older)).JWT.Secret);
        var report = await bench.RunAsync(signer: older, batchSize: 3);

        Assert.True(report.StoppedEarly);
        Assert.Equal(2 + 3, proxy.Asked);
        Assert.Equal(5, report.Left[nameof(SigningRefusalReason.OperationUnsupported)]);
        Assert.Equal((2, 7), (report.AwaitingSettings, report.AwaitingCmpSecrets));
        Assert.False(report.RunAgain);
        Assert.Equal(before, bench.Snapshot());
        Assert.Contains(bench.Log.All, l => l.Level == LogLevel.Warning
            && l.Text == "Sealed secrets: the signer answered \"unsupported\" for every secret of a batch of 3, so the rest were not offered to it in this pass.");
    }

    /// <summary>
    /// A settings change that replaces a secret between the pass reading its envelope and
    /// writing the new one wins: the pass's write is conditional on the envelope it read.
    /// </summary>
    [Fact]
    public async Task A_secret_replaced_while_it_was_being_resealed_keeps_the_replacement()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        byte[]? replacement = null;
        var racing = RacingSigner.Over(bench.Signer, async () =>
        {
            if (replacement != null)
                return;
            await bench.Store(bench.Signer).WriteAsync(new SettingsChange
            {
                Set = new Dictionary<string, JsonNode?> { ["Email_Password"] = JsonValue.Create("a-new-mail-password-0123456789") },
                Actor = Upgrade, Source = SettingsSource.Api,
            });
            replacement = bench.Setting("Email_Password").Value;
        });

        var report = await bench.RunAsync(signer: racing);

        Assert.Equal(1, report.Resealed);
        Assert.Equal(1, report.Left[SealedSecretResealReport.Changed]);
        Assert.Equal(replacement, bench.Setting("Email_Password").Value);
        Assert.Equal(2, bench.Setting("Email_Password").Version);
        Assert.Equal("a-new-mail-password-0123456789", (await StartAsync(bench, bench.Signer)).Email.Password);
        Assert.Equal(0, report.Awaiting);
    }

    /// <summary>A signer over another that runs something of the test's after each re-seal it serves and before the pass writes.</summary>
    public class RacingSigner : DispatchProxy
    {
        private ISigningService _inner = null!;
        private Func<Task> _afterReseal = null!;

        /// <summary>A signer over <paramref name="inner"/> that awaits <paramref name="afterReseal"/> after each re-seal.</summary>
        public static ISigningService Over(ISigningService inner, Func<Task> afterReseal)
        {
            var proxy = Create<ISigningService, RacingSigner>();
            var self = (RacingSigner)(object)proxy;
            (self._inner, self._afterReseal) = (inner, afterReseal);
            return proxy;
        }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var result = targetMethod!.Invoke(_inner, args);
            return targetMethod.Name == nameof(ISigningService.ResealSecretAsync) ? ThenAsync((Task<ResealedSecret>)result!) : result;
        }

        private async Task<ResealedSecret> ThenAsync(Task<ResealedSecret> reseal)
        {
            var resealed = await reseal;
            await _afterReseal();
            return resealed;
        }
    }

    /// <summary>
    /// Nothing a pass writes down, in the node's log, the signer's log, the node's audit record
    /// or the signer's audit rows, holds a secret, an envelope, the passphrase or the system
    /// key: whether the secrets were re-sealed, refused or damaged.
    /// </summary>
    [Fact]
    public async Task No_log_line_and_no_audit_record_holds_a_secret_an_envelope_the_passphrase_or_the_key()
    {
        var bench = new Bench();
        await bench.SeedSettingsAsync();
        const string cmpSecret = "a-cmp-shared-secret-that-must-not-be-logged-0123456789";
        var token = await bench.SeedCmpAsync(cmpSecret);
        var damaged = await bench.SeedCmpAsync("a-damaged-cmp-secret-that-must-not-be-logged");
        var damagedEnvelope = bench.Cmp(damaged);
        damagedEnvelope[^3] ^= 0x40;
        bench.ChangeCmp(damaged, Convert.ToBase64String(damagedEnvelope));
        var envelopes = new List<byte[]> { bench.Setting("JWT_Secret").Value!, bench.Setting("Email_Password").Value!, bench.Cmp(token), damagedEnvelope };

        await bench.RunAsync(signer: bench.Before);
        await bench.RunAsync();
        await bench.RunAsync();
        envelopes.AddRange([bench.Setting("JWT_Secret").Value!, bench.Setting("Email_Password").Value!, bench.Cmp(token)]);

        var recorded = bench.Recorded();
        Assert.Contains("ResealSecret", recorded);
        Assert.Contains("Sealed secrets:", recorded);
        var secrets = new[] { JwtSecret, MailPassword, cmpSecret, "a-damaged-cmp-secret-that-must-not-be-logged",
            Encoding.UTF8.GetString(SignerTestWorld.KeyWrappingPassphrase) };
        foreach (var secret in secrets)
        {
            Assert.DoesNotContain(secret, recorded);
            Assert.DoesNotContain(Convert.ToHexString(Encoding.UTF8.GetBytes(secret)), recorded, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes(secret)), recorded);
            Assert.DoesNotContain(Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret))), recorded, StringComparison.OrdinalIgnoreCase);
        }
        foreach (var bytes in envelopes.Append(bench.World["ca-rsa"].PrivateKeyPkcs8))
        {
            Assert.DoesNotContain(Convert.ToHexString(bytes), recorded, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(bytes), recorded);
            // Nor any stretch of one: the ciphertext and tag are the last bytes of an envelope.
            Assert.DoesNotContain(Convert.ToHexString(bytes[^24..]), recorded, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Convert.ToBase64String(bytes[^24..]), recorded);
        }
    }

    /// <summary>
    /// Needs no server: the questions a pass asks translate for PostgreSQL, and the write is one
    /// statement conditional on the envelope that was read.
    /// </summary>
    [Fact]
    public void The_questions_a_pass_asks_translate_for_postgresql()
    {
        using var db = new ModularCA.Database.ModularCADbContext(new DbContextOptionsBuilder<ModularCA.Database.ModularCADbContext>()
            .UseNpgsql("Host=localhost;Database=none;Username=none;Password=none").Options);

        var awaiting = SealedSecretReseal.AwaitingCmp(db.EnrollmentTokens.AsNoTracking()).OrderBy(t => t.Id).Select(t => t.Id).Take(2).ToQueryString();
        Assert.Contains("\"CmpSecretWrapped\" IS NOT NULL", awaiting);
        Assert.Contains("LIKE", awaiting);
        // The text of a legacy envelope that holds a CMP shared secret begins with these, and a version 3 one does not.
        var version1 = Convert.ToBase64String([.. WrappedSecretEnvelope.Magic, 1, (byte)SecretKind.CmpSharedSecret]);
        var version3 = Convert.ToBase64String([.. WrappedSecretEnvelope.Magic, 3, (byte)SecretKind.CmpSharedSecret]);
        Assert.Equal(("TUNBVwEB", "TUNBVwMB"), (version1, version3));
        Assert.Contains(version1, awaiting);
        Assert.DoesNotContain(version3, awaiting);

        var old = new byte[] { 1, 2, 3 };
        var setting = db.SettingsSecrets.Where(s => s.Key == "JWT_Secret" && s.Kind == "wrapped" && s.Value == old).ToQueryString();
        Assert.Contains("\"Value\" = @", setting);
        var id = Guid.NewGuid();
        var text = "old";
        var cmp = db.EnrollmentTokens.Where(t => t.Id == id && t.CmpSecretWrapped == text).ToQueryString();
        Assert.Contains("\"CmpSecretWrapped\" = @", cmp);
    }
}
