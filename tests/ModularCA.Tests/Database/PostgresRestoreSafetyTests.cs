using System.IO.Compression;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using ModularCA.Bootstrap;
using ModularCA.Bootstrap.Crypto;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The database steps of the restore fixes, on a real PostgreSQL server (<c>MODULARCA_TEST_PG</c>)
/// with the runtime roles (<see cref="OwnershipFixture"/>): the restore ends every session the
/// restored database knows of; a restore marker that could not be queued is told apart from a
/// database that has no queue, and <c>--queue-restore-marker</c> queues it once, with the node
/// stopped; and the key rows a restore compares are read from the live database. The whole
/// restore, snapshot and way back included, is driven by <c>UnattendedRestoreDrillTests</c> and
/// <c>RestoreDrillTests</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Two)]
public sealed class PostgresRestoreSafetyTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    private static string Server => Environment.GetEnvironmentVariable(ServerVariable)!;

    /// <summary>A restore's lock as the command line takes it, without the grace for a node stopped a moment ago.</summary>
    private static readonly IRestoreExclusion CommandLine = new OwnConnectionRestoreExclusion(TimeSpan.Zero);

    private static ModularCADbContext Open(OwnershipFixture f) =>
        new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(PostgresConnection.Build(f.App)).Options);

    private static SystemConfig Target(OwnershipFixture f)
    {
        var config = new SystemConfig();
        config.DB.App = f.App;
        config.DB.Audit = f.Audit;
        return config;
    }

    private static Task<long> QueuedMarkersAsync(OwnershipFixture f) => f.CountAsync(f.AppDatabase,
        $"SELECT count(*) FROM \"SignerFactQueue\" WHERE \"Type\" = {(int)ModularCA.Journal.RecordType.RestoreMarker}");

    /// <summary>An archive in the backup format holding only a manifest, and the key file it opens with.</summary>
    private static (string Archive, string KeyFile) WriteArchive(string directory)
    {
        Directory.CreateDirectory(directory);
        var key = RandomNumberGenerator.GetBytes(BackupKeyManager.KeySize);
        var keyFile = Path.Combine(directory, "backup.key");
        File.WriteAllBytes(keyFile, key);
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
        using (var writer = new StreamWriter(zip.CreateEntry("manifest.json").Open()))
            writer.Write("{\"Version\":\"1.0\",\"Timestamp\":\"2026-12-01T02:00:00Z\",\"InstanceId\":\"" + new string('7', 64) + "\"}");
        var archive = Path.Combine(directory, "modularca-backup-20261201-020000.enc");
        using var archiveKey = new BackupArchiveKey(BackupEncryptionMode.RandomKey, (byte[])key.Clone(), null, 0, 0, 0);
        BackupArchiveFile.WriteEncrypted(archive, buffer.ToArray(), archiveKey);
        return (archive, keyFile);
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_restore_ends_every_session_the_restored_database_knows_of()
    {
        await using var f = await OwnershipFixture.CreateAsync(Server, OwnershipLayout.Fresh);
        var (maya, omar) = (Guid.NewGuid(), Guid.NewGuid());
        await using (var db = Open(f))
        {
            db.Users.Add(new UserEntity { Id = maya, Username = "maya", Email = "maya@example.test", IsActive = true, SecurityStamp = "archive-stamp-maya" });
            db.Users.Add(new UserEntity { Id = omar, Username = "omar", Email = "omar@example.test", IsActive = false, SecurityStamp = "archive-stamp-omar" });
            db.RefreshTokens.Add(new RefreshTokenEntity { Id = Guid.NewGuid(), UserId = maya, Token = "live-1", ExpiresAt = DateTime.UtcNow.AddDays(1) });
            db.RefreshTokens.Add(new RefreshTokenEntity { Id = Guid.NewGuid(), UserId = maya, Token = "live-2", ExpiresAt = DateTime.UtcNow.AddDays(1) });
            db.RefreshTokens.Add(new RefreshTokenEntity { Id = Guid.NewGuid(), UserId = omar, Token = "live-3", ExpiresAt = DateTime.UtcNow.AddDays(1) });
            db.RefreshTokens.Add(new RefreshTokenEntity { Id = Guid.NewGuid(), UserId = omar, Token = "revoked", ExpiresAt = DateTime.UtcNow.AddDays(1), IsRevoked = true, RevokedAt = DateTime.UtcNow.AddDays(-1) });
            await db.SaveChangesAsync();
        }

        Assert.True(await BackupRestore.EndSessionsAfterRestoreAsync(PostgresConnection.Build(f.App)));

        await using (var db = Open(f))
        {
            var stamps = await db.Users.IgnoreQueryFilters().ToDictionaryAsync(u => u.Id, u => u.SecurityStamp);
            Assert.NotEqual("archive-stamp-maya", stamps[maya]);
            Assert.NotEqual("archive-stamp-omar", stamps[omar]);
            Assert.False(await db.RefreshTokens.AnyAsync(t => !t.IsRevoked));
        }
        // No fact for the signer rides on it: the restore marker says what happened.
        Assert.Equal(0, await f.CountAsync(f.AppDatabase, "SELECT count(*) FROM \"SignerFactQueue\""));
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Sessions_that_cannot_be_ended_are_a_failure_with_the_statements_to_run()
    {
        var nowhere = new DbInstance { Host = "127.0.0.1", Port = 1, Database = "absent", Username = "nobody", Password = "x", SslMode = "Disable" };
        var output = new StringWriter();
        var console = Console.Out;
        Console.SetOut(output);
        bool ended;
        try
        {
            ended = await BackupRestore.EndSessionsAfterRestoreAsync(PostgresConnection.Build(nowhere));
        }
        finally
        {
            Console.SetOut(console);
        }

        Assert.False(ended);
        Assert.Contains("UPDATE \"RefreshTokens\" SET \"IsRevoked\" = true", output.ToString());
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task A_marker_that_cannot_be_queued_is_a_failure_and_a_database_without_a_queue_is_not()
    {
        await using var f = await OwnershipFixture.CreateAsync(Server, OwnershipLayout.Fresh);
        const string manifest = """{"Version":"1.0","Timestamp":"2026-12-01T02:00:00Z"}""";

        var queued = await BackupRestore.QueueRestoreMarkerAsync(PostgresConnection.Build(f.App), "a.enc", manifest);
        Assert.Equal(BackupRestore.RestoreMarkerQueue.Queued, queued.Outcome);
        Assert.Null(queued.Problem);

        var absent = new DbInstance
        {
            Host = f.App.Host, Port = f.App.Port, Database = f.AppDatabase + "-absent",
            Username = f.App.Username, Password = f.App.Password, SslMode = f.App.SslMode,
        };
        var failed = await BackupRestore.QueueRestoreMarkerAsync(PostgresConnection.Build(absent), "a.enc", manifest);
        Assert.Equal(BackupRestore.RestoreMarkerQueue.Failed, failed.Outcome);
        Assert.False(string.IsNullOrWhiteSpace(failed.Problem));

        await f.ExecuteAsync(f.AppDatabase, "DROP TABLE \"SignerFactQueue\"");
        var noQueue = await BackupRestore.QueueRestoreMarkerAsync(PostgresConnection.Build(f.App), "a.enc", manifest);
        Assert.Equal(BackupRestore.RestoreMarkerQueue.NoQueue, noQueue.Outcome);
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_requeue_queues_one_marker_and_refuses_a_second_or_a_running_node()
    {
        await using var f = await OwnershipFixture.CreateAsync(Server, OwnershipLayout.Fresh);
        var work = Path.Combine(Path.GetTempPath(), $"mca-requeue-{Guid.NewGuid():N}");
        try
        {
            var (archive, keyFile) = WriteArchive(work);
            var keys = new BackupKeySource(KeyFilePath: keyFile);

            // A node serving from the database: refused, nothing queued.
            await using (var node = new ServingDatabaseLock(PostgresConnection.Build(f.App), RestoreLock.NodeKey))
            {
                Assert.Equal(ServingLockAttemptKind.Held, (await node.TryTakeAsync()).Kind);
                var (inUse, inUseLine) = await BackupRestore.RequeueRestoreMarkerAsync(archive, keys, false, Target(f), CommandLine);
                Assert.Equal(BackupRestore.RequeueExit.Refused, inUse);
                Assert.StartsWith("RESTORE MARKER: REFUSED", inUseLine);
                Assert.EndsWith("Nothing was changed.", inUseLine);
            }
            Assert.Equal(0, await QueuedMarkersAsync(f));

            var (exit, line) = await BackupRestore.RequeueRestoreMarkerAsync(archive, keys, false, Target(f), CommandLine);
            Assert.Equal(BackupRestore.RequeueExit.Queued, exit);
            Assert.StartsWith("RESTORE MARKER: QUEUED", line);
            Assert.Equal(1, await QueuedMarkersAsync(f));
            Assert.NotEmpty((byte[])(await QueuedPayloadAsync(f))!);

            // A second is refused: the first is still waiting for the node.
            var (again, againLine) = await BackupRestore.RequeueRestoreMarkerAsync(archive, keys, false, Target(f), CommandLine);
            Assert.Equal(BackupRestore.RequeueExit.Refused, again);
            Assert.Contains("queued already", againLine);
            Assert.Equal(1, await QueuedMarkersAsync(f));

            // A plain ZIP is refused unless the command line allows it.
            var plain = Path.Combine(work, "plain.zip");
            using (var zip = ZipFile.Open(plain, ZipArchiveMode.Create))
            using (var writer = new StreamWriter(zip.CreateEntry("manifest.json").Open()))
                writer.Write("""{"Version":"1.0"}""");
            var (plainExit, plainLine) = await BackupRestore.RequeueRestoreMarkerAsync(plain, null, false, Target(f), CommandLine);
            Assert.Equal(BackupRestore.RequeueExit.Refused, plainExit);
            Assert.Contains("not encrypted", plainLine);
        }
        finally
        {
            try { Directory.Delete(work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_key_rows_a_restore_compares_are_read_from_the_live_database()
    {
        await using var f = await OwnershipFixture.CreateAsync(Server, OwnershipLayout.Fresh);
        var caId = Guid.NewGuid();
        await using (var db = Open(f))
        {
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = caId, Name = "Root", Label = "root", Type = "Root", KeyStorageType = "Software" });
            await db.SaveChangesAsync();
        }

        var live = await RestoreKeysSetAside.ReadLiveAsync(PostgresConnection.Build(f.App));

        Assert.Equal(caId, Assert.Single(live.Cas).Id);
        Assert.Empty(live.Generations);
        Assert.Empty(live.SshKeys);
        // Every CA the archive lacks is named.
        var finding = RestoreKeysSetAside.Compare(live, RestoreKeysSetAside.Inventory.Empty, [], new Dictionary<string, byte[]>());
        Assert.StartsWith("CA 'Root' (root)", Assert.Single(finding.SetAside));
    }

    private static async Task<object?> QueuedPayloadAsync(OwnershipFixture f)
    {
        await using var conn = new Npgsql.NpgsqlConnection(PostgresConnection.Build(f.App));
        await conn.OpenAsync();
        await using var cmd = new Npgsql.NpgsqlCommand(
            $"SELECT \"Payload\" FROM \"SignerFactQueue\" WHERE \"Type\" = {(int)ModularCA.Journal.RecordType.RestoreMarker}", conn);
        return await cmd.ExecuteScalarAsync();
    }
}
