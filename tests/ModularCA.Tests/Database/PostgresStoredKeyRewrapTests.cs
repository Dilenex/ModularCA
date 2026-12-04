using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The start-time re-wrap of stored end-entity keys against a real PostgreSQL database migrated
/// to the latest migration. The in-memory provider has no conditional UPDATE, no transaction and
/// no advisory lock, so only here is it shown that the signer's write is the one statement that
/// changes a row only while it still holds the wrap that was read, that two re-wraps of one row
/// at once leave one wrap that opens, and that a second process leaves a running pass alone.
/// Opt-in through <c>MODULARCA_TEST_PG</c>, as <see cref="PostgresUpgradeHarnessTests"/>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Five)]
public class PostgresStoredKeyRewrapTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    /// <summary>A database, the keys of a signer-test world, and signers over both.</summary>
    private sealed class Install(string connection, SignerTestWorld world)
    {
        public SignerTestWorld World { get; } = world;
        public RecordingAuditService Audit { get; } = new();

        public ModularCADbContext Open() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);

        /// <summary>A signer of its own scopes over the world's keys, as a signer process over this database.</summary>
        public InProcessSigningService Signer()
        {
            var services = new ServiceCollection();
            services.AddDbContext<ModularCADbContext>(o => o.UseNpgsql(connection));
            var scopes = services.BuildServiceProvider().GetRequiredService<IServiceScopeFactory>();
            return new InProcessSigningService(World.Keystore, scopes, new DatabaseSignerAuditSink(scopes), World.Persistence,
                NullLogger<InProcessSigningService>.Instance, unlocked: true, keyWrapping: SignerTestWorld.KeyWrapping);
        }

        public async Task<StoredKeyRewrapReport> RunAsync(ISigningService signer, int batchSize = 2)
        {
            await using var db = Open();
            return await new StoredKeyRewrap(db, signer, Audit, NullLogger<StoredKeyRewrap>.Instance, batchSize).RunAsync();
        }

        public string CaRsaSerial => CertificateUtil.FormatSerialNumber(World["ca-rsa"].Certificate.SerialNumber);

        /// <summary>The certificate row of <c>ca-rsa</c>, by which the pass reads that the wrapping key is RSA.</summary>
        public async Task SeedCaAsync()
        {
            await using var db = Open();
            var ca = World["ca-rsa"].Certificate;
            db.Certificates.Add(Row(ca, CaRsaSerial, isCa: true));
            await db.SaveChangesAsync();
        }

        /// <summary>An end-entity row holding the leaf's key as 0.2.0 and earlier stored one: RSA-OAEP under <c>ca-rsa</c>, no marker.</summary>
        public async Task<Guid> SeedLeafAsync(bool sha1 = false, Action<CertificateEntity>? change = null)
        {
            var wrap = LegacyStoredKeyWrap.RsaOaep(World["ca-rsa"].PublicKey, KeyCodec.PrivateKey(World["leaf"].PrivateKeyPkcs8), sha1);
            var row = Row(World["leaf"].Certificate, Convert.ToHexString(Guid.NewGuid().ToByteArray()), isCa: false);
            (row.EncryptedAesForPrivateKey, row.AesKeyEncryptionIv, row.EncryptedPrivateKey, row.EncryptionCertSerialNumber)
                = (wrap.WrappedKey, wrap.Iv, wrap.Ciphertext, CaRsaSerial);
            change?.Invoke(row);
            await using var db = Open();
            db.Certificates.Add(row);
            await db.SaveChangesAsync();
            return row.CertificateId;
        }

        public async Task<Guid> SeedRequestAsync()
        {
            var wrap = LegacyStoredKeyWrap.RsaOaep(World["ca-rsa"].PublicKey, KeyCodec.PrivateKey(World["leaf"].PrivateKeyPkcs8));
            var row = new CertRequestEntity
            {
                CSR = "stored-request", Subject = "CN=stored.request.test", Status = "Pending",
                EncryptedAesForPrivateKey = wrap.WrappedKey, AesKeyEncryptionIv = wrap.Iv, EncryptedPrivateKey = wrap.Ciphertext,
                EncryptionCertSerialNumber = CaRsaSerial,
            };
            await using var db = Open();
            db.CertificateRequests.Add(row);
            await db.SaveChangesAsync();
            return row.Id;
        }

        private static CertificateEntity Row(Org.BouncyCastle.X509.X509Certificate certificate, string serial, bool isCa) => new()
        {
            CertificateId = Guid.NewGuid(), SerialNumber = serial,
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), IsCA = isCa,
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"), RawCertificate = certificate.GetEncoded(),
            SubjectAlternativeNamesJson = "[]", KeyUsagesJson = "[]", ExtendedKeyUsagesJson = "[]",
            NotBefore = certificate.NotBefore, NotAfter = certificate.NotAfter,
        };

        public async Task<CertificateEntity> CertificateAsync(Guid id)
        {
            await using var db = Open();
            return await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == id);
        }

        public bool OpensToTheLeafKey(byte[] wrapped, byte[] iv, byte[] ciphertext)
            => KeyCodec.PrivateKeyInfoOf(KeyEncryptionUtil.DecryptPrivateKey(wrapped, iv, ciphertext, World["ca-rsa"].PublicKey, SignerTestWorld.KeyWrappingPassphrase))
                .GetDerEncoded().AsSpan().SequenceEqual(World["leaf"].PrivateKeyPkcs8);
    }

    private static async Task OnPostgresAsync(Func<Install, string, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_storedkey");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            var install = new Install(connection, SignerTestWorld.Create());
            await install.SeedCaAsync();
            await scenario(install, connection);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }

    /// <summary>
    /// Rows as an early version left them are moved at a start, in batches, each by the signer's
    /// own conditional UPDATE; a corrupt row is left and counted; the start after finds only
    /// that row; and a row a restore brings back in the old form is moved again.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task Old_rows_in_a_real_database_are_moved_at_a_start_and_a_restored_row_is_moved_again() =>
        OnPostgresAsync(async (install, _) =>
        {
            var leaves = new List<Guid>();
            for (var i = 0; i < 4; i++)
                leaves.Add(await install.SeedLeafAsync(sha1: i == 3));
            var corrupt = await install.SeedLeafAsync(change: row => row.EncryptedAesForPrivateKey![40] ^= 0x10);
            var request = await install.SeedRequestAsync();
            var original = await install.CertificateAsync(leaves[0]);
            var signer = install.Signer();

            var report = await install.RunAsync(signer);

            Assert.Equal(5, report.Rewrapped);
            Assert.Equal(1, report.Left[nameof(SigningRefusalReason.IntegrityFailure)]);
            Assert.Equal(1, report.AwaitingCertificates);
            Assert.Equal(0, report.AwaitingRequests);
            Assert.Equal(1, report.AwaitingRsaWrapped);
            Assert.False(report.RunAgain);
            foreach (var id in leaves)
            {
                var row = await install.CertificateAsync(id);
                Assert.Equal(StoredKeyWrap.Passphrase, row.PrivateKeyWrap);
                Assert.Equal(KeyEncryptionUtil.PassphraseWrapLength, row.EncryptedAesForPrivateKey!.Length);
                Assert.True(install.OpensToTheLeafKey(row.EncryptedAesForPrivateKey, row.AesKeyEncryptionIv!, row.EncryptedPrivateKey!));
            }
            Assert.Equal(original.EncryptedPrivateKey, (await install.CertificateAsync(leaves[0])).EncryptedPrivateKey);
            Assert.Null((await install.CertificateAsync(corrupt)).PrivateKeyWrap);
            await using (var db = install.Open())
            {
                var requestRow = await db.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == request);
                Assert.Equal(StoredKeyWrap.Passphrase, requestRow.PrivateKeyWrap);
                Assert.True(install.OpensToTheLeafKey(requestRow.EncryptedAesForPrivateKey!, requestRow.AesKeyEncryptionIv!, requestRow.EncryptedPrivateKey!));
                Assert.Equal(6, await db.SignerAudit.CountAsync(a => a.Operation == "RewrapStoredKey"));
                Assert.Equal(5, await db.SignerAudit.CountAsync(a => a.Operation == "RewrapStoredKey" && a.Outcome == SignerAuditEntity.AllowedOutcome));
            }

            // The real export path hands out the key the row held before the move.
            var pkcs12 = await signer.ExportKeyAsync(new KeyRef(leaves[0]), new ExportWrap(ExportWrap.Pkcs12, "pw"),
                new SigningContext("export-test", SigningPurpose.Export, null, null));
            var store = new Org.BouncyCastle.Pkcs.Pkcs12StoreBuilder().Build();
            store.Load(new MemoryStream(pkcs12), "pw".ToCharArray());
            Assert.Equal(install.World["leaf"].PrivateKeyPkcs8,
                Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(store.GetKey(store.Aliases.Single(store.IsKeyEntry)).Key).GetDerEncoded());

            // The next start: only the corrupt row is found, and it is left again.
            var moved = await install.CertificateAsync(leaves[0]);
            var again = await install.RunAsync(signer);
            Assert.Equal(0, again.Rewrapped);
            Assert.Equal(1, again.Left.Values.Sum());
            Assert.Equal(moved.EncryptedAesForPrivateKey, (await install.CertificateAsync(leaves[0])).EncryptedAesForPrivateKey);

            // A restore of an older backup brings the row back as it was; the start after it moves it again.
            await using (var db = install.Open())
            {
                var restored = await db.Certificates.SingleAsync(c => c.CertificateId == leaves[0]);
                (restored.EncryptedAesForPrivateKey, restored.PrivateKeyWrap) = (original.EncryptedAesForPrivateKey, null);
                await db.SaveChangesAsync();
            }
            Assert.Equal(1, (await install.RunAsync(signer)).Rewrapped);
            var afterRestore = await install.CertificateAsync(leaves[0]);
            Assert.Equal(StoredKeyWrap.Passphrase, afterRestore.PrivateKeyWrap);
            Assert.True(install.OpensToTheLeafKey(afterRestore.EncryptedAesForPrivateKey!, afterRestore.AesKeyEncryptionIv!, afterRestore.EncryptedPrivateKey!));
        });

    /// <summary>
    /// Two signers asked to re-wrap the same rows at once: for every row one writes and the
    /// other finds it done, and the row holds one wrap, marked, that opens to the key.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task Two_rewraps_of_one_row_at_once_leave_one_wrap_that_opens() =>
        OnPostgresAsync(async (install, _) =>
        {
            var leaves = new List<Guid>();
            for (var i = 0; i < 12; i++)
                leaves.Add(await install.SeedLeafAsync());
            var context = new SigningContext("race-test", SigningPurpose.StoredKeyRewrap, null, null);
            var first = install.Signer();
            var second = install.Signer();

            foreach (var id in leaves)
            {
                var stored = new StoredKeyRef(StoredKeyHolder.Certificate, id);
                var outcomes = await Task.WhenAll(
                    Task.Run(() => first.RewrapStoredKeyAsync(stored, context)),
                    Task.Run(() => second.RewrapStoredKeyAsync(stored, context)));

                Assert.Equal([StoredKeyRewrapOutcome.Rewrapped, StoredKeyRewrapOutcome.AlreadyCurrent], outcomes.Order());
                var row = await install.CertificateAsync(id);
                Assert.Equal(StoredKeyWrap.Passphrase, row.PrivateKeyWrap);
                Assert.True(install.OpensToTheLeafKey(row.EncryptedAesForPrivateKey!, row.AesKeyEncryptionIv!, row.EncryptedPrivateKey!));
            }
        });

    /// <summary>
    /// While another session holds the pass's advisory lock, a pass touches nothing and says it
    /// is to be run again; once the lock is free it runs.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public Task A_pass_another_process_is_running_is_left_to_it() =>
        OnPostgresAsync(async (install, connection) =>
        {
            var leaf = await install.SeedLeafAsync();
            var signer = install.Signer();
            await using var other = new NpgsqlConnection(connection);
            await other.OpenAsync();
            await using (var take = new NpgsqlCommand($"SELECT pg_advisory_lock({StoredKeyRewrap.LockClass}, {StoredKeyRewrap.LockKey})", other))
                await take.ExecuteNonQueryAsync();

            var held = await install.RunAsync(signer);

            Assert.True(held.HeldByAnotherNode);
            Assert.True(held.RunAgain);
            Assert.Equal(0, held.Examined);
            Assert.Equal(1, held.AwaitingCertificates);
            Assert.Null((await install.CertificateAsync(leaf)).PrivateKeyWrap);
            await using (var db = install.Open())
                Assert.Equal(0, await db.SignerAudit.CountAsync());

            await using (var release = new NpgsqlCommand($"SELECT pg_advisory_unlock({StoredKeyRewrap.LockClass}, {StoredKeyRewrap.LockKey})", other))
                await release.ExecuteNonQueryAsync();

            var free = await install.RunAsync(signer);
            Assert.Equal(1, free.Rewrapped);
            Assert.False(free.RunAgain);
            // The lock is released with the pass: another session can take it at once.
            await using var retake = new NpgsqlCommand($"SELECT pg_try_advisory_lock({StoredKeyRewrap.LockClass}, {StoredKeyRewrap.LockKey})", other);
            Assert.True((bool)(await retake.ExecuteScalarAsync())!);
        });

}

/// <summary>
/// Needs no server: the questions a pass of <see cref="StoredKeyRewrap"/> asks translate for
/// PostgreSQL, and ask for exactly the rows the two partial indexes cover, so a start on an
/// install with no such row reads two empty indexes. The last is the shape of the signer's
/// conditional write.
/// </summary>
public class StoredKeyRewrapQueryTests
{
    [Fact]
    public void The_questions_a_pass_asks_translate_and_match_the_partial_indexes()
    {
        using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>()
            .UseNpgsql("Host=localhost;Database=none;Username=none;Password=none").Options);

        var certificates = StoredKeyRewrap.Awaiting(db.Certificates.AsNoTracking()).OrderBy(c => c.CertificateId).Select(c => c.CertificateId).Take(2).ToQueryString();
        var requests = StoredKeyRewrap.Awaiting(db.CertificateRequests.AsNoTracking()).OrderBy(r => r.Id).Select(r => r.Id).Take(2).ToQueryString();
        foreach (var sql in new[] { certificates, requests })
            Assert.Contains("\"EncryptedAesForPrivateKey\" IS NOT NULL AND c.\"PrivateKeyWrap\" IS NULL", sql);

        foreach (var entity in new[] { typeof(CertificateEntity), typeof(CertRequestEntity) })
        {
            var index = Assert.Single(db.Model.FindEntityType(entity)!.GetIndexes(), i => i.GetDatabaseName()!.EndsWith("_StoredKeyAwaitingRewrap", StringComparison.Ordinal));
            Assert.Equal("\"EncryptedAesForPrivateKey\" IS NOT NULL AND \"PrivateKeyWrap\" IS NULL", index.GetFilter());
        }

        Assert.Contains("GROUP BY", StoredKeyRewrap.Awaiting(db.Certificates.AsNoTracking())
            .GroupBy(c => c.EncryptionCertSerialNumber).Select(g => new { Serial = g.Key, Count = g.Count() }).ToQueryString());

        var held = new byte[] { 1, 2, 3 };
        var id = Guid.NewGuid();
        var conditional = db.Certificates.Where(c => c.CertificateId == id && c.PrivateKeyWrap == null && c.EncryptedAesForPrivateKey == held).ToQueryString();
        Assert.Contains("\"PrivateKeyWrap\" IS NULL", conditional);
        Assert.Contains("\"EncryptedAesForPrivateKey\" = @", conditional);
    }
}
