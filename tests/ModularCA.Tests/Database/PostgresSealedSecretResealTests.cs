using System.Text;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Settings;
using ModularCA.Database;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The start-time re-seal of the secrets kept behind the signer against a real PostgreSQL
/// database migrated to the latest migration. The in-memory provider has no conditional UPDATE,
/// no transaction and no advisory lock, so only here is it shown that the pass's write is the
/// one statement that changes a row only while it still holds the envelope that was read, on a
/// bytea column and on a text one, and that a second process leaves a running pass alone.
/// Opt-in through <c>MODULARCA_TEST_PG</c>, as <see cref="PostgresStoredKeyRewrapTests"/>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Five)]
public class PostgresSealedSecretResealTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string JwtSecret = "jwt-signing-secret-in-a-real-database-0123456789abcdef";
    private const string MailPassword = "the-mail-relay-password-0123456789";
    private static readonly SettingsActor Upgrade = new(null, "upgrade-test");
    private static readonly SigningContext Cmp = new("cmp", SigningPurpose.Cmp, null, null);

    /// <summary>A database, the keys of a signer-test world, and signers over both.</summary>
    private sealed class Install(string connection, SignerTestWorld world)
    {
        public SignerTestWorld World { get; } = world;
        public RecordingAuditService Audit { get; } = new();
        private readonly Guid _user = Guid.NewGuid();

        public ModularCADbContext Open() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);

        /// <summary>A signer of its own scopes over the world's keys; with no passphrase it is the signer of a build up to 0.4.6.</summary>
        public InProcessSigningService Signer(bool withPassphrase = true)
        {
            var services = new ServiceCollection();
            services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
            var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
            return new InProcessSigningService(World.Keystore, scopes, new DatabaseSignerAuditSink(scopes), World.Persistence,
                NullLogger<InProcessSigningService>.Instance, unlocked: true, keyWrapping: withPassphrase ? SignerTestWorld.KeyWrapping : null);
        }

        public SettingsStore Store(ISigningService signer) => new(Open(), Audit, signer, NullLogger<SettingsStore>.Instance);

        public async Task<SealedSecretResealReport> RunAsync(ISigningService signer, int batchSize = 2)
        {
            await using var db = Open();
            return await new SealedSecretReseal(db, signer, Audit, NullLogger<SealedSecretReseal>.Instance, batchSize).RunAsync();
        }

        /// <summary>The secret settings and the user the tokens belong to, as the earlier build left them.</summary>
        public async Task SeedAsync()
        {
            await using (var db = Open())
            {
                db.Users.Add(new UserEntity { Id = _user, Username = "maya", Email = "maya@example.test", IsActive = true, SecurityStamp = "s" });
                await db.SaveChangesAsync();
            }
            var before = Signer(withPassphrase: false);
            await Store(before).MarkImportedAsync("upgrade-test");
            await Store(before).WriteAsync(new SettingsChange
            {
                Set = new Dictionary<string, JsonNode?> { ["JWT_Secret"] = JsonValue.Create(JwtSecret), ["Email_Password"] = JsonValue.Create(MailPassword) },
                Actor = Upgrade, Source = SettingsSource.Import,
            });
        }

        /// <summary>An enrollment token whose CMP shared secret the earlier build sealed.</summary>
        public async Task<Guid> SeedCmpAsync(string secret, Func<byte[], byte[]>? change = null)
        {
            var envelope = await Signer(withPassphrase: false).WrapSecretAsync(SecretKind.CmpSharedSecret, Encoding.UTF8.GetBytes(secret), Cmp);
            var row = new EnrollmentTokenEntity
            {
                Token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32)), CreatedByUserId = _user,
                CmpSecretWrapped = Convert.ToBase64String(change?.Invoke(envelope) ?? envelope),
                CmpReferenceValue = $"ref-{Guid.NewGuid():N}", ExpiresAt = DateTime.UtcNow.AddDays(1),
            };
            await using var db = Open();
            db.EnrollmentTokens.Add(row);
            await db.SaveChangesAsync();
            return row.Id;
        }

        public async Task<SettingSecretEntity> SettingAsync(string key)
        {
            await using var db = Open();
            return await db.SettingsSecrets.AsNoTracking().SingleAsync(s => s.Key == key);
        }

        public async Task<byte[]> CmpAsync(Guid id)
        {
            await using var db = Open();
            return Convert.FromBase64String((await db.EnrollmentTokens.AsNoTracking().SingleAsync(t => t.Id == id)).CmpSecretWrapped!);
        }

        /// <summary>The secrets as a start reads them: from the store, through the signer, onto a configuration.</summary>
        public async Task<SystemConfig> ReadSecretsAsync(ISigningService signer)
        {
            var config = new SystemConfig();
            var store = Store(signer);
            Assert.Empty(await store.ApplySecretsAsync(await store.LoadAsync(), config));
            return config;
        }
    }

    private static async Task OnPostgresAsync(Func<Install, string, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_reseal");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            var install = new Install(connection, SignerTestWorld.Create());
            await install.SeedAsync();
            await scenario(install, connection);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }

    /// <summary>
    /// Secrets as an earlier build left them are read at a start as they were, sealed again in
    /// batches, each by one conditional UPDATE; a damaged one is left and counted; the start
    /// after finds only that one; and an envelope a restore brings back is sealed again.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task Legacy_secrets_in_a_real_database_are_resealed_at_a_start_and_a_restored_one_is_resealed_again() =>
        OnPostgresAsync(async (install, _) =>
        {
            var tokens = new List<Guid>();
            for (var i = 0; i < 5; i++)
                tokens.Add(await install.SeedCmpAsync($"cmp-secret-{i}-0123456789abcdef"));
            var damaged = await install.SeedCmpAsync("a-damaged-cmp-secret", envelope => { envelope[^4] ^= 0x08; return envelope; });
            var jwtBefore = await install.SettingAsync("JWT_Secret");
            Assert.Equal(WrappedSecretEnvelope.Version2, jwtBefore.Value![4]);
            var signer = install.Signer();

            // The start reads the legacy envelopes before the pass has touched them.
            Assert.Equal(JwtSecret, (await install.ReadSecretsAsync(signer)).JWT.Secret);

            var report = await install.RunAsync(signer);

            Assert.Equal(7, report.Resealed);
            Assert.Equal(1, report.Left[nameof(SigningRefusalReason.IntegrityFailure)]);
            Assert.Equal((0, 1), (report.AwaitingSettings, report.AwaitingCmpSecrets));
            Assert.False(report.RunAgain);
            var jwtAfter = await install.SettingAsync("JWT_Secret");
            Assert.Equal(WrappedSecretEnvelope.Version3, jwtAfter.Value![4]);
            Assert.Equal(WrappedSecretEnvelope.Version3, (await install.SettingAsync("Email_Password")).Value![4]);
            Assert.Equal((jwtBefore.Version, jwtBefore.Revision), (jwtAfter.Version, jwtAfter.Revision));
            for (var i = 0; i < tokens.Count; i++)
            {
                var envelope = await install.CmpAsync(tokens[i]);
                Assert.Equal(WrappedSecretEnvelope.Version3, envelope[4]);
                Assert.Equal($"cmp-secret-{i}-0123456789abcdef", Encoding.UTF8.GetString(await signer.UnwrapSecretAsync(envelope, Cmp)));
            }
            Assert.Equal(WrappedSecretEnvelope.Version1, (await install.CmpAsync(damaged))[4]);
            var read = await install.ReadSecretsAsync(signer);
            Assert.Equal((JwtSecret, MailPassword), (read.JWT.Secret, read.Email.Password));
            await using (var db = install.Open())
            {
                Assert.Equal(8, await db.SignerAudit.CountAsync(a => a.Operation == "ResealSecret"));
                Assert.Equal(7, await db.SignerAudit.CountAsync(a => a.Operation == "ResealSecret" && a.Outcome == SignerAuditEntity.AllowedOutcome));
                Assert.Equal(1, await db.SettingsHistory.CountAsync(h => h.Key == "JWT_Secret"));
            }

            // The next start: only the damaged one is found, and it is left again.
            var again = await install.RunAsync(signer);
            Assert.Equal(0, again.Resealed);
            Assert.Equal(1, again.Left.Values.Sum());
            Assert.Equal(jwtAfter.Value, (await install.SettingAsync("JWT_Secret")).Value);

            // A restore of an older backup brings the envelope back as it was; the start after it seals it again.
            await using (var db = install.Open())
            {
                (await db.SettingsSecrets.SingleAsync(s => s.Key == "JWT_Secret")).Value = jwtBefore.Value;
                await db.SaveChangesAsync();
            }
            Assert.Equal(1, (await install.RunAsync(signer)).Resealed);
            Assert.Equal(WrappedSecretEnvelope.Version3, (await install.SettingAsync("JWT_Secret")).Value![4]);
            Assert.Equal(JwtSecret, (await install.ReadSecretsAsync(signer)).JWT.Secret);
        });

    /// <summary>
    /// A row that changes between the pass reading its envelope and writing the new one keeps
    /// what the other writer put there: a secret setting replaced through the settings store,
    /// and a CMP secret's text replaced, each while the signer was re-sealing the old envelope.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task The_write_changes_a_row_only_while_it_still_holds_the_envelope_that_was_read() =>
        OnPostgresAsync(async (install, _) =>
        {
            var token = await install.SeedCmpAsync("the-first-cmp-secret-0123456789");
            var signer = install.Signer();
            var replacedCmp = Convert.ToBase64String(await signer.WrapSecretAsync(SecretKind.CmpSharedSecret, "the-second-cmp-secret-0123456789"u8.ToArray(), Cmp));
            var raced = false;
            var racing = SealedSecretResealTests.RacingSigner.Over(signer, async () =>
            {
                if (raced)
                    return;
                raced = true;
                // Another node, between this pass's read and its write.
                await install.Store(signer).WriteAsync(new SettingsChange
                {
                    Set = new Dictionary<string, JsonNode?>
                    {
                        ["Email_Password"] = JsonValue.Create("a-new-mail-password-0123456789"),
                        ["JWT_Secret"] = JsonValue.Create("a-rotated-jwt-secret-0123456789-0123456789-0123456789"),
                    },
                    Actor = Upgrade, Source = SettingsSource.Api,
                });
                await using var db = install.Open();
                (await db.EnrollmentTokens.SingleAsync(t => t.Id == token)).CmpSecretWrapped = replacedCmp;
                await db.SaveChangesAsync();
            });

            var report = await install.RunAsync(racing);

            // Email_Password was being re-sealed when everything changed; JWT_Secret was read before and is stale too.
            Assert.Equal(0, report.Resealed);
            Assert.Equal(2, report.Left[SealedSecretResealReport.Changed]);
            Assert.Equal(0, report.Awaiting);
            var read = await install.ReadSecretsAsync(signer);
            Assert.Equal(("a-rotated-jwt-secret-0123456789-0123456789-0123456789", "a-new-mail-password-0123456789"), (read.JWT.Secret, read.Email.Password));
            Assert.Equal(2, (await install.SettingAsync("JWT_Secret")).Version);
            await using (var db = install.Open())
                Assert.Equal(replacedCmp, (await db.EnrollmentTokens.AsNoTracking().SingleAsync(t => t.Id == token)).CmpSecretWrapped);
            Assert.Equal("the-second-cmp-secret-0123456789", Encoding.UTF8.GetString(await signer.UnwrapSecretAsync(await install.CmpAsync(token), Cmp)));
        });

    /// <summary>A CMP secret whose text is replaced by another legacy envelope while its own is being re-sealed keeps the replacement, which the next pass seals.</summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_cmp_secret_replaced_while_it_was_being_resealed_keeps_the_replacement() =>
        OnPostgresAsync(async (install, _) =>
        {
            await using (var db = install.Open())
                await db.SettingsSecrets.ExecuteDeleteAsync();
            var token = await install.SeedCmpAsync("the-first-cmp-secret-0123456789");
            var signer = install.Signer();
            var replacement = Convert.ToBase64String(await install.Signer(withPassphrase: false)
                .WrapSecretAsync(SecretKind.CmpSharedSecret, "the-second-cmp-secret-0123456789"u8.ToArray(), Cmp));
            var raced = false;
            var racing = SealedSecretResealTests.RacingSigner.Over(signer, async () =>
            {
                if (raced)
                    return;
                raced = true;
                await using var db = install.Open();
                (await db.EnrollmentTokens.SingleAsync(t => t.Id == token)).CmpSecretWrapped = replacement;
                await db.SaveChangesAsync();
            });

            var report = await install.RunAsync(racing);

            Assert.Equal(0, report.Resealed);
            Assert.Equal(1, report.Left[SealedSecretResealReport.Changed]);
            Assert.Equal(1, report.AwaitingCmpSecrets);
            await using (var db = install.Open())
                Assert.Equal(replacement, (await db.EnrollmentTokens.AsNoTracking().SingleAsync(t => t.Id == token)).CmpSecretWrapped);

            Assert.Equal(1, (await install.RunAsync(signer)).Resealed);
            var envelope = await install.CmpAsync(token);
            Assert.Equal(WrappedSecretEnvelope.Version3, envelope[4]);
            Assert.Equal("the-second-cmp-secret-0123456789", Encoding.UTF8.GetString(await signer.UnwrapSecretAsync(envelope, Cmp)));
        });

    /// <summary>
    /// While another session holds the pass's advisory lock, a pass touches nothing and says it
    /// is to be run again; once the lock is free it runs. The lock is the pass's own: the
    /// stored-key pass's lock does not hold it up.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_pass_another_process_is_running_is_left_to_it() =>
        OnPostgresAsync(async (install, connection) =>
        {
            var signer = install.Signer();
            var jwtBefore = (await install.SettingAsync("JWT_Secret")).Value;
            await using var other = new NpgsqlConnection(connection);
            await other.OpenAsync();
            await using (var take = new NpgsqlCommand($"SELECT pg_advisory_lock({StartupPassLock.LockClass}, {SealedSecretReseal.LockKey})", other))
                await take.ExecuteNonQueryAsync();

            var held = await install.RunAsync(signer);

            Assert.True(held.HeldByAnotherNode);
            Assert.True(held.RunAgain);
            Assert.Equal(0, held.Examined);
            Assert.Equal(2, held.AwaitingSettings);
            Assert.Equal(jwtBefore, (await install.SettingAsync("JWT_Secret")).Value);
            await using (var db = install.Open())
                Assert.Equal(0, await db.SignerAudit.CountAsync(a => a.Operation == "ResealSecret"));

            await using (var release = new NpgsqlCommand($"SELECT pg_advisory_unlock({StartupPassLock.LockClass}, {SealedSecretReseal.LockKey})", other))
                await release.ExecuteNonQueryAsync();
            await using (var takeOther = new NpgsqlCommand($"SELECT pg_advisory_lock({StoredKeyRewrap.LockClass}, {StoredKeyRewrap.LockKey})", other))
                await takeOther.ExecuteNonQueryAsync();

            var free = await install.RunAsync(signer);
            Assert.Equal(2, free.Resealed);
            Assert.False(free.RunAgain);
            await using var retake = new NpgsqlCommand($"SELECT pg_try_advisory_lock({StartupPassLock.LockClass}, {SealedSecretReseal.LockKey})", other);
            Assert.True((bool)(await retake.ExecuteScalarAsync())!);
        });
}
