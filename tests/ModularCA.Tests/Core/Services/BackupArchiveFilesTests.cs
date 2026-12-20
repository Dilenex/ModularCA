using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Tests.Api;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The archives the console lists, downloads and takes in (<see cref="BackupArchiveFiles"/>), and
/// the verification record's results carried from run to run, over real files.
/// </summary>
public sealed class BackupArchiveFilesTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "mca-archives-" + Guid.NewGuid().ToString("N")[..12]);
    private string Dir => Path.Combine(_root, "backups");

    /// <summary>Creates the backup directory inside a parent that holds files of its own.</summary>
    public BackupArchiveFilesTests() => Directory.CreateDirectory(Dir);

    /// <summary>Removes both.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    private string Put(string name, byte[]? bytes = null)
    {
        var path = Path.Combine(Dir, name);
        File.WriteAllBytes(path, bytes ?? BackupArchiveEndpointTests.Archive(200));
        Thread.Sleep(40);
        return path;
    }

    [Fact]
    public void The_list_holds_backups_and_uploads_newest_first_and_nothing_else()
    {
        Put("modularca-backup-20260101-000000-aa.enc");
        Put("modularca-upload-20250101-000000-bb.enc");
        Put("modularca-backup-20260102-000000.zip");
        Put("pre-restore-20260103-000000.enc");
        Put(BackupVerificationRecord.FileName, "{}"u8.ToArray());
        Put(".upload-0123.part");
        Put("modularca-upload-20250101-000000-cc.zip");

        Assert.Equal(
            ["modularca-backup-20260102-000000.zip", "modularca-upload-20250101-000000-bb.enc", "modularca-backup-20260101-000000-aa.enc"],
            BackupArchiveFiles.List(Dir).Select(f => f.Name));
    }

    [Theory]
    [InlineData("../outside.enc")]
    [InlineData("..\\outside.enc")]
    [InlineData("modularca-backup-x/../../outside.enc")]
    [InlineData("modularca-backup-x\\..\\..\\outside.enc")]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData(null)]
    [InlineData(".modularca-backup-x.enc")]
    [InlineData("pre-restore-20260103-000000.enc")]
    [InlineData("backup-verification.json")]
    [InlineData("modularca-backup-missing.enc")]
    [InlineData("MODULARCA-BACKUP-20260101-000000-AA.ENC")]
    public void Find_refuses_whatever_is_not_a_listed_archive_by_its_exact_name(string? name)
    {
        File.WriteAllBytes(Path.Combine(_root, "outside.enc"), BackupArchiveEndpointTests.Archive(200));
        Put("modularca-backup-20260101-000000-aa.enc");
        Put("pre-restore-20260103-000000.enc");
        Put(BackupVerificationRecord.FileName, "{}"u8.ToArray());

        Assert.Null(BackupArchiveFiles.Find(Dir, name));
    }

    /// <summary>
    /// A link in the backup directory named as an archive, pointing at an archive outside it, is
    /// neither listed nor found, so a restore cannot be pointed through it. Skipped (returns) where
    /// the platform or the account cannot create links.
    /// </summary>
    [Fact]
    public void Find_refuses_a_link_named_as_an_archive()
    {
        var outside = Path.Combine(_root, "outside.enc");
        File.WriteAllBytes(outside, BackupArchiveEndpointTests.Archive(200));
        const string name = "modularca-backup-20260101-000000-link.enc";
        try
        {
            File.CreateSymbolicLink(Path.Combine(Dir, name), outside);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            // Windows without the privilege to create links.
            return;
        }

        Assert.Null(BackupArchiveFiles.Find(Dir, name));
        Assert.DoesNotContain(BackupArchiveFiles.List(Dir), f => f.Name == name);
    }

    [Fact]
    public void Find_returns_a_listed_archive_of_either_kind()
    {
        Put("modularca-backup-20260101-000000-aa.enc");
        Put("modularca-upload-20250101-000000-bb.enc");

        Assert.Equal(Path.Combine(Dir, "modularca-backup-20260101-000000-aa.enc"), BackupArchiveFiles.Find(Dir, "modularca-backup-20260101-000000-aa.enc")!.FullName);
        Assert.NotNull(BackupArchiveFiles.Find(Dir + Path.DirectorySeparatorChar, "modularca-upload-20250101-000000-bb.enc"));
    }

    [Theory]
    [InlineData("modularca-backup-20261201-020000-0123abcd.enc", "modularca-upload-20261201-020000-0123abcd.enc")]
    [InlineData("modularca-upload-20261201-020000.enc", "modularca-upload-20261201-020000.enc")]
    [InlineData("modularca-backup-20261201-020000.zip", null)]
    [InlineData("modularca-backup-20261201 (1).enc", null)]
    [InlineData("modularca-backup-.enc", null)]
    [InlineData("modularca-backup-a.b.enc", null)]
    [InlineData("../modularca-backup-x.enc", null)]
    [InlineData("pre-restore-20261201-020000.enc", null)]
    [InlineData("modularca-backup-x.enc\n", null)]
    [InlineData(null, null)]
    public void An_upload_is_kept_under_the_upload_prefix_only_when_named_as_an_encrypted_archive(string? uploaded, string? stored)
        => Assert.Equal(stored, BackupArchiveFiles.StoredNameForUpload(uploaded));

    [Fact]
    public async Task Receiving_stops_past_the_cap_and_keeps_nothing()
    {
        var path = Path.Combine(Dir, ".upload-test.part");

        Assert.False(await BackupArchiveFiles.ReceiveAsync(path, new MemoryStream(new byte[300_001]), 300_000, CancellationToken.None));
        Assert.False(File.Exists(path));

        Assert.True(await BackupArchiveFiles.ReceiveAsync(path, new MemoryStream(new byte[300_000]), 300_000, CancellationToken.None));
        Assert.Equal(300_000, new FileInfo(path).Length);
    }

    [Fact]
    public async Task Receiving_never_writes_over_a_file_already_there()
    {
        var path = Put(".upload-taken.part", [1, 2, 3]);

        await Assert.ThrowsAsync<IOException>(() => BackupArchiveFiles.ReceiveAsync(path, new MemoryStream(new byte[10]), 100, CancellationToken.None));
        Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
    }

    [Fact]
    public void Only_a_current_encrypted_archive_header_passes_the_upload_check()
    {
        Assert.True(BackupArchiveFiles.CheckUploadedArchive(Put("a.part")).Valid);

        var legacy = BackupArchiveEndpointTests.Archive(200);
        legacy[0] = 0;
        Assert.False(BackupArchiveFiles.CheckUploadedArchive(Put("b.part", legacy)).Valid);

        var badVersion = BackupArchiveEndpointTests.Archive(200);
        badVersion[4] = 9;
        Assert.False(BackupArchiveFiles.CheckUploadedArchive(Put("c.part", badVersion)).Valid);

        Assert.False(BackupArchiveFiles.CheckUploadedArchive(Put("d.part", BackupArchiveEndpointTests.Archive(70))).Valid);
        Assert.False(BackupArchiveFiles.CheckUploadedArchive(Put("e.part", "MCAB"u8.ToArray())).Valid);
        Assert.False(BackupArchiveFiles.CheckUploadedArchive(Put("f.part", [])).Valid);
    }

    [Fact]
    public void Verification_is_what_the_job_recorded_for_a_backup_and_the_upload_check_for_an_upload()
    {
        var checkedAt = new DateTime(2026, 12, 1, 2, 0, 0, DateTimeKind.Utc);
        var passed = new FileInfo(Put("modularca-backup-20261201-000000-aa.enc"));
        var failed = new FileInfo(Put("modularca-backup-20261202-000000-bb.enc"));
        var unchecked_ = new FileInfo(Put("modularca-backup-20261203-000000-cc.enc"));
        var uploaded = new FileInfo(Put("modularca-upload-20250101-000000-dd.enc"));
        var record = new BackupVerificationRecord(checkedAt.AddDays(1),
        [
            new(failed.Name, false, checkedAt, ["Unsupported encrypted backup format version: 9"]),
            new(passed.Name, true),
        ]);

        Assert.Equal(new BackupArchiveVerification("passed", checkedAt.AddDays(1), null, "job"), BackupArchiveFiles.VerificationOf(passed, record));
        var failure = BackupArchiveFiles.VerificationOf(failed, record);
        Assert.Equal(("failed", checkedAt, "job"), (failure.State, failure.CheckedAtUtc, failure.Source));
        Assert.Equal(["Unsupported encrypted backup format version: 9"], failure.Issues!);
        Assert.Equal(new BackupArchiveVerification("unchecked", null, null, null), BackupArchiveFiles.VerificationOf(unchecked_, record));
        Assert.Equal(new BackupArchiveVerification("unchecked", null, null, null), BackupArchiveFiles.VerificationOf(passed, null));
        var upload = BackupArchiveFiles.VerificationOf(uploaded, null);
        Assert.Equal(("passed", "upload"), (upload.State, upload.Source));
    }

    [Fact]
    public void A_run_keeps_what_an_earlier_run_found_for_archives_still_present_that_it_did_not_check()
    {
        var first = new DateTime(2026, 12, 1, 2, 0, 0, DateTimeKind.Utc);
        var second = first.AddDays(1);
        var oldest = new FileInfo(Put("modularca-backup-20261130-000000-aa.enc"));
        var middle = new FileInfo(Put("modularca-backup-20261201-000000-bb.enc"));
        var newest = new FileInfo(Put("modularca-backup-20261202-000000-cc.enc"));
        var previous = new BackupVerificationRecord(first,
        [
            new(middle.Name, true),
            new(oldest.Name, false, first.AddHours(-1), ["x"]),
            new("modularca-backup-20261101-000000-gone.enc", true, first),
        ]);
        var found = new List<BackupVerificationRecord.Archive> { new(newest.Name, true, second) };

        var merged = BackupVerificationJob.CarryForward(found, previous, [newest, middle, oldest]);

        Assert.Equal([newest.Name, middle.Name, oldest.Name], merged.Select(a => a.FileName));
        Assert.Equal([second, first, first.AddHours(-1)], merged.Select(a => a.CheckedAtUtc!.Value));
        Assert.Equal([true, true, false], merged.Select(a => a.Valid));
        Assert.Equal(found, BackupVerificationJob.CarryForward(found, null, [newest, middle, oldest]));
    }

    [Fact]
    public void A_record_written_before_check_times_and_reasons_were_kept_still_reads()
    {
        File.WriteAllText(Path.Combine(Dir, BackupVerificationRecord.FileName),
            """{"verifiedAtUtc":"2026-12-01T02:00:00Z","archives":[{"fileName":"modularca-backup-a.enc","valid":true}]}""");

        var record = BackupVerificationRecord.TryRead(Dir)!;

        var archive = Assert.Single(record.Archives);
        Assert.Equal(("modularca-backup-a.enc", true, (DateTime?)null), (archive.FileName, archive.Valid, archive.CheckedAtUtc));
        Assert.Null(archive.Issues);
    }
}
