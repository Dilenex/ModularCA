using System.Text.Json;
using ModularCA.Core.Services.Updates;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.Updates;

/// <summary>
/// The service's half of the console's software update, with a throwaway release key in place of
/// the built-in one: a signed, newer package is staged; every other upload is refused with its own
/// code and leaves nothing behind; an apply request is written whole, once, with what the host
/// helper checks; eligibility follows the host; and the helper's result is audited once.
/// </summary>
public sealed class SoftwareUpdateServiceTests : IDisposable
{
    private readonly string _base = Directory.CreateTempSubdirectory("mca-update-").FullName;
    private readonly MLDsaPrivateKeyParameters _private;
    private readonly MLDsaPublicKeyParameters _public;
    private readonly SoftwareUpdateLayout _layout;

    public SoftwareUpdateServiceTests()
    {
        (_private, _public) = SignedPackageTests.NewKey();
        _layout = new SoftwareUpdateLayout(_base);
        Directory.CreateDirectory(_layout.UpdatesDirectory);
    }

    /// <summary>Removes the working directory.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_base, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>A host where every condition for applying holds, files under the working directory.</summary>
    private SoftwareUpdateHost EligibleHost()
    {
        var host = Path.Combine(_base, "host");
        Directory.CreateDirectory(host);
        string File(string name)
        {
            var path = Path.Combine(host, name);
            System.IO.File.WriteAllText(path, "x");
            return path;
        }
        return new SoftwareUpdateHost
        {
            IsLinux = true,
            UnderSystemd = true,
            ExpectedBaseDirectory = _base,
            ContainerMarkers = [Path.Combine(host, "no-dockerenv")],
            ContainerVariable = false,
            DpkgList = Path.Combine(host, "no-dpkg-list"),
            ScriptUnit = File("modularca.service"),
            HelperScript = File("modularca-apply-update.sh"),
            HelperPathUnit = File("modularca-update.path"),
            HelperEnabledLinks = [File("paths.target.wants-modularca-update.path")],
        };
    }

    private SoftwareUpdateService Service(string current = "1.1.0", SoftwareUpdateHost? host = null, MLDsaPublicKeyParameters? key = null)
        => new(_layout, key ?? _public, current, host ?? EligibleHost()) { FreeSpace = _ => long.MaxValue };

    /// <summary>An upload area holding a package signed for <paramref name="version"/>, or as <paramref name="write"/> makes it.</summary>
    private UpdateUploadArea Upload(SoftwareUpdateService service, string version = "1.2.0", Action<string>? write = null, MLDsaPrivateKeyParameters? key = null, MLDsaPublicKeyParameters? keyPublic = null)
    {
        var area = service.BeginUpload()!;
        if (write != null)
        {
            write(area.PackagePath);
            return area;
        }
        SignedPackageTests.WriteTarGz(area.PackagePath);
        SignedPackage.Append(area.PackagePath, null, version, SignedPackage.LinuxX64, key ?? _private, keyPublic ?? _public);
        return area;
    }

    /// <summary>Nothing of an upload or a stage is left in the updates directory.</summary>
    private void AssertNothingLeft()
        => Assert.Empty(Directory.EnumerateFileSystemEntries(_layout.UpdatesDirectory));

    [Fact]
    public void A_signed_newer_package_is_staged_under_its_signed_version()
    {
        var service = Service();
        var area = Upload(service, "1.2.0");

        var (staged, refusal) = service.Stage(area, "whatever-the-browser-said.tar.gz", "alice");

        Assert.Null(refusal);
        Assert.Equal("1.2.0", staged!.Version);
        Assert.Equal("modularca-1.2.0-linux-x64.tar.gz", staged.FileName);
        Assert.Equal("whatever-the-browser-said.tar.gz", staged.UploadedName);
        Assert.Equal(ReleaseSignature.Fingerprint(_public), staged.SigningKeyFingerprint);
        Assert.Equal("alice", staged.StagedBy);
        var path = Path.Combine(_layout.StagedDirectory, staged.FileName);
        Assert.True(File.Exists(path));
        Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))), staged.Sha256);
        Assert.False(Directory.Exists(area.Directory));
        Assert.Equal(staged, service.ReadStaged());
        Assert.Equal(["staged"], Directory.EnumerateFileSystemEntries(_layout.UpdatesDirectory).Select(Path.GetFileName));
    }

    [Fact]
    public void A_new_package_replaces_the_staged_one()
    {
        var service = Service();
        service.Stage(Upload(service, "1.2.0"), null, "alice");

        var (staged, refusal) = service.Stage(Upload(service, "1.3.0"), null, "bob");

        Assert.Null(refusal);
        Assert.Equal("1.3.0", service.ReadStaged()!.Version);
        Assert.Equal(["modularca-1.3.0-linux-x64.tar.gz", "staged.json"],
            Directory.EnumerateFiles(_layout.StagedDirectory).Select(Path.GetFileName).Order(StringComparer.Ordinal));
        Assert.Equal("bob", staged!.StagedBy);
    }

    public static TheoryData<string, string> Refusals => new()
    {
        { "unsigned", SignedPackage.Codes.Unsigned },
        { "trailing", SignedPackage.Codes.TrailingBytes },
        { "tampered", SignedPackage.Codes.HashMismatch },
        { "bad-signature", SignedPackage.Codes.SignatureInvalid },
        { "other-key", SignedPackage.Codes.WrongKey },
        { "only-trailer", SignedPackage.Codes.EmptyPackage },
        { "same-version", UpdateRefusalCodes.SameVersion },
        { "older", UpdateRefusalCodes.Downgrade },
        { "older-pre-release", UpdateRefusalCodes.Downgrade },
        { "other-platform", SignedPackage.Codes.PlatformMismatch },
        { "missing", UpdateRefusalCodes.PackageMissing },
    };

    [Theory]
    [MemberData(nameof(Refusals))]
    public void A_package_that_does_not_pass_is_refused_with_its_code_and_nothing_is_kept(string kind, string code)
    {
        var service = Service("1.1.0");
        var (otherPrivate, otherPublic) = SignedPackageTests.NewKey();
        var area = kind switch
        {
            "unsigned" => Upload(service, write: p => SignedPackageTests.WriteTarGz(p)),
            "trailing" => Upload(service, write: p => { SignedPackageTests.WriteTarGz(p); Sign(p, "1.2.0"); File.AppendAllText(p, "x"); }),
            "tampered" => Upload(service, write: p => { SignedPackageTests.WriteTarGz(p); Sign(p, "1.2.0"); FlipByte(p, 50); }),
            "bad-signature" => Upload(service, write: p => { SignedPackageTests.WriteTarGz(p); Sign(p, "1.2.0"); BreakSignature(p); }),
            "other-key" => Upload(service, "1.2.0", key: otherPrivate, keyPublic: otherPublic),
            "only-trailer" => Upload(service, write: p => { var t = Path.Combine(_base, "t.tar.gz"); SignedPackageTests.WriteTarGz(t); Sign(t, "1.2.0"); File.WriteAllBytes(p, File.ReadAllBytes(t)[^SignedPackage.TrailerLength..]); }),
            "same-version" => Upload(service, "1.1.0"),
            "older" => Upload(service, "1.0.9"),
            "older-pre-release" => Upload(service, "1.1.0-rc.9"),
            "other-platform" => Upload(service, write: p => { SignedPackageTests.WriteTarGz(p); SignedPackage.Append(p, null, "1.2.0", "win-x64", _private, _public); }),
            "missing" => service.BeginUpload()!,
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };

        var (staged, refusal) = service.Stage(area, "modularca-1.2.0-linux-x64.tar.gz", "alice");

        Assert.Null(staged);
        Assert.Equal(code, refusal!.Code);
        Assert.False(string.IsNullOrWhiteSpace(refusal.Message));
        AssertNothingLeft();
    }

    [Fact]
    public void A_refusal_leaves_the_staged_package_in_place()
    {
        var service = Service();
        service.Stage(Upload(service, "1.2.0"), null, "alice");

        var (_, refusal) = service.Stage(Upload(service, write: p => SignedPackageTests.WriteTarGz(p)), null, "mallory");

        Assert.Equal(SignedPackage.Codes.Unsigned, refusal!.Code);
        Assert.Equal("1.2.0", service.ReadStaged()!.Version);
    }

    [Fact]
    public async Task An_oversize_package_is_refused_while_it_streams_and_its_part_removed()
    {
        var path = Path.Combine(_layout.UpdatesDirectory, "big.part");
        using var source = new RepeatingStream(200_001);

        var refusal = await SoftwareUpdateService.ReceiveAsync(path, source, 200_000, UpdateRefusalCodes.PackageTooLarge, CancellationToken.None);

        Assert.Equal(UpdateRefusalCodes.PackageTooLarge, refusal!.Code);
        Assert.False(File.Exists(path));
    }

    [Fact]
    public async Task A_package_within_the_cap_is_streamed_to_its_file()
    {
        var path = Path.Combine(_layout.UpdatesDirectory, "small.part");
        using var source = new RepeatingStream(300_000);

        Assert.Null(await SoftwareUpdateService.ReceiveAsync(path, source, 300_000, UpdateRefusalCodes.PackageTooLarge, CancellationToken.None));
        Assert.Equal(300_000, new FileInfo(path).Length);
    }

    [Fact]
    public void Too_little_free_space_is_refused()
    {
        var service = new SoftwareUpdateService(_layout, _public, "1.1.0", EligibleHost()) { FreeSpace = _ => 1000 };

        var (_, refusal) = service.Stage(Upload(service, "1.2.0"), null, "alice");

        Assert.Equal(UpdateRefusalCodes.InsufficientSpace, refusal!.Code);
        Assert.Equal(UpdateRefusalCodes.InsufficientSpace, service.CheckFreeSpace(400)!.Code);
        Assert.Null(service.CheckFreeSpace(333));
        AssertNothingLeft();
    }

    [Fact]
    public void An_unknown_running_version_accepts_nothing()
    {
        var service = Service("unknown");

        var (_, refusal) = service.Stage(Upload(service, "1.2.0"), null, "alice");

        Assert.Equal(UpdateRefusalCodes.CurrentVersionUnknown, refusal!.Code);
    }

    [Fact]
    public void An_apply_request_is_written_whole_with_what_the_helper_checks()
    {
        var service = Service();
        var (staged, _) = service.Stage(Upload(service, "1.2.0"), null, "alice");

        var (request, refusal) = service.RequestApply("bob");

        Assert.Null(refusal);
        Assert.Matches("^[0-9a-f]{32}$", request!.RequestId);
        Assert.Equal(staged!.FileName, request.FileName);
        Assert.Equal(staged.Sha256, request.Sha256);
        Assert.Equal("1.2.0", request.Version);
        Assert.Equal("bob", request.RequestedBy);

        var json = File.ReadAllText(_layout.RequestPath);
        using var doc = JsonDocument.Parse(json);
        Assert.Equal(["requestId", "fileName", "sha256", "version", "requestedBy", "requestedAt"], doc.RootElement.EnumerateObject().Select(p => p.Name));
        Assert.Equal(request, service.ReadPendingRequest());
        Assert.DoesNotContain(Directory.EnumerateFiles(_layout.UpdatesDirectory), f => f.EndsWith(".tmp", StringComparison.Ordinal));
        Assert.DoesNotContain("verify", json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void While_a_request_waits_nothing_is_staged_discarded_or_requested_again()
    {
        var service = Service();
        service.Stage(Upload(service, "1.2.0"), null, "alice");
        service.RequestApply("bob");

        Assert.Equal(UpdateRefusalCodes.ApplyPending, service.RequestApply("bob").Refusal!.Code);
        Assert.Equal(UpdateRefusalCodes.ApplyPending, service.Discard(out _)!.Code);
        Assert.Equal(UpdateRefusalCodes.ApplyPending, service.Stage(Upload(service, "1.3.0"), null, "carol").Refusal!.Code);
        Assert.Equal("1.2.0", service.ReadStaged()!.Version);
    }

    [Fact]
    public void A_staged_package_changed_on_disk_is_not_requested()
    {
        var service = Service();
        var (staged, _) = service.Stage(Upload(service, "1.2.0"), null, "alice");
        FlipByte(Path.Combine(_layout.StagedDirectory, staged!.FileName), 40);

        var (request, refusal) = service.RequestApply("bob");

        Assert.Null(request);
        Assert.Equal(UpdateRefusalCodes.StagedInvalid, refusal!.Code);
        Assert.False(File.Exists(_layout.RequestPath));
    }

    [Fact]
    public void Nothing_staged_is_nothing_to_request_or_discard()
    {
        var service = Service();

        Assert.Equal(UpdateRefusalCodes.NothingStaged, service.RequestApply("bob").Refusal!.Code);
        Assert.Equal(UpdateRefusalCodes.NothingStaged, service.Discard(out _)!.Code);
    }

    [Fact]
    public void Discarding_removes_the_staged_package()
    {
        var service = Service();
        service.Stage(Upload(service, "1.2.0"), null, "alice");

        Assert.Null(service.Discard(out var discarded));

        Assert.Equal("1.2.0", discarded!.Version);
        Assert.Null(service.ReadStaged());
        AssertNothingLeft();
    }

    [Fact]
    public void An_install_that_cannot_be_updated_from_the_console_still_stages_but_never_requests()
    {
        var host = EligibleHost();
        var service = Service(host: new SoftwareUpdateHost
        {
            IsLinux = true, UnderSystemd = true, ExpectedBaseDirectory = _base, ContainerMarkers = [], ContainerVariable = false,
            DpkgList = host.DpkgList, ScriptUnit = host.ScriptUnit, HelperScript = host.HelperScript, HelperPathUnit = host.HelperPathUnit,
            HelperEnabledLinks = [Path.Combine(_base, "not-enabled")],
        });

        Assert.Null(service.Stage(Upload(service, "1.2.0"), null, "alice").Refusal);
        var (request, refusal) = service.RequestApply("bob");

        Assert.Null(request);
        Assert.Equal(UpdateRefusalCodes.NotEligible, refusal!.Code);
        Assert.False(File.Exists(_layout.RequestPath));
        var status = service.Status();
        Assert.False(status.CanApply);
        Assert.Equal(UpdateEligibility.Codes.HelperDisabled, status.ReasonCode);
        Assert.True(status.CanStage);
        Assert.NotNull(status.Staged);
    }

    public static TheoryData<UpdateHostFacts, string?> EligibilityCases => new()
    {
        { Facts(), null },
        { Facts() with { IsLinux = false, InContainer = true }, UpdateEligibility.Codes.NotLinux },
        { Facts() with { InContainer = true, DebianPackage = true }, UpdateEligibility.Codes.Container },
        { Facts() with { DebianPackage = true, UnderSystemd = false }, UpdateEligibility.Codes.DebianPackage },
        { Facts() with { UnderSystemd = false }, UpdateEligibility.Codes.NotSystemd },
        { Facts() with { InExpectedDirectory = false }, UpdateEligibility.Codes.UnexpectedDirectory },
        { Facts() with { InstalledByScript = false }, UpdateEligibility.Codes.NotScriptInstall },
        { Facts() with { HelperInstalled = false, HelperEnabled = false }, UpdateEligibility.Codes.HelperMissing },
        { Facts() with { HelperEnabled = false }, UpdateEligibility.Codes.HelperDisabled },
        { Facts() with { UpdatesWritable = false }, UpdateEligibility.Codes.UpdatesUnavailable },
    };

    private static UpdateHostFacts Facts() => new(true, true, false, false, true, true, true, true, true);

    [Theory]
    [MemberData(nameof(EligibilityCases))]
    public void Eligibility_names_the_first_condition_that_fails(UpdateHostFacts facts, string? code)
    {
        var result = UpdateEligibility.Evaluate(facts);

        Assert.Equal(code == null, result.CanApply);
        Assert.Equal(code, result.ReasonCode);
        Assert.Equal(code == null, result.Reason == null);
    }

    [Fact]
    public void The_host_facts_follow_the_files_the_service_can_see()
    {
        var host = EligibleHost();
        Assert.True(UpdateEligibility.Evaluate(host.Facts(_layout)).CanApply);

        File.Delete(host.HelperEnabledLinks[0]);
        Assert.Equal(UpdateEligibility.Codes.HelperDisabled, UpdateEligibility.Evaluate(host.Facts(_layout)).ReasonCode);
        File.WriteAllText(host.DpkgList, "x");
        Assert.Equal(UpdateEligibility.Codes.DebianPackage, UpdateEligibility.Evaluate(host.Facts(_layout)).ReasonCode);
        File.WriteAllText(host.ContainerMarkers[0], "x");
        Assert.Equal(UpdateEligibility.Codes.Container, UpdateEligibility.Evaluate(host.Facts(_layout)).ReasonCode);
    }

    [Fact]
    public async Task A_result_whose_mark_cannot_be_written_is_audited_once_by_the_process()
    {
        var service = Service("1.1.0");
        File.WriteAllText(_layout.ResultPath,
            """{"requestId":"","fromVersion":"1.1.0","toVersion":"","outcome":"refused","reason":"not signed","finishedAt":"2026-12-14T10:00:00Z","signatureVerified":false,"log":""}""");
        Directory.CreateDirectory(_layout.ReportedPath);
        var audit = new Recorder();

        Assert.NotNull(await service.ReportResultOnceAsync(audit));
        Assert.Null(await service.ReportResultOnceAsync(audit));

        Assert.Equal(AuditActionType.UpdateFailed, Assert.Single(audit.Entries).Action);
    }

    [Fact]
    public async Task The_helper_s_result_is_audited_once()
    {
        var service = Service("1.2.0");
        File.WriteAllText(_layout.ResultPath,
            """{"requestId":"0123456789abcdef0123456789abcdef","fromVersion":"1.1.0","toVersion":"1.2.0","outcome":"applied","reason":"installed 1.2.0","finishedAt":"2026-12-14T10:00:00Z","signatureVerified":true,"log":"ok"}""");
        var audit = new Recorder();

        Assert.NotNull(await service.ReportResultOnceAsync(audit));
        Assert.Null(await service.ReportResultOnceAsync(audit));
        Assert.Null(await Service("1.2.0").ReportResultOnceAsync(audit));

        var entry = Assert.Single(audit.Entries);
        Assert.Equal(AuditActionType.UpdateApplied, entry.Action);
        Assert.True(entry.Success);
        Assert.Contains("\"signatureVerified\":true", JsonSerializer.Serialize(entry.Details));
    }

    [Fact]
    public async Task An_unverified_install_is_audited_as_such()
    {
        var service = Service("1.2.0");
        File.WriteAllText(_layout.ResultPath,
            """{"requestId":"","fromVersion":"1.1.0","toVersion":"1.2.0","outcome":"applied","reason":"installed 1.2.0; NOT verified","finishedAt":"2026-12-14T10:00:00Z","signatureVerified":false,"log":""}""");
        var audit = new Recorder();

        await service.ReportResultOnceAsync(audit);

        var entry = Assert.Single(audit.Entries);
        Assert.Equal(AuditActionType.UpdateApplied, entry.Action);
        Assert.Contains("\"signatureVerified\":false", JsonSerializer.Serialize(entry.Details));
    }

    [Fact]
    public async Task A_refusal_or_an_install_that_does_not_run_is_audited_as_a_failure()
    {
        var audit = new Recorder();
        File.WriteAllText(_layout.ResultPath,
            """{"requestId":"0123456789abcdef0123456789abcdef","fromVersion":"1.1.0","toVersion":"1.2.0","outcome":"refused","reason":"the package's signature did not verify","finishedAt":"x","signatureVerified":false,"log":""}""");
        await Service("1.1.0").ReportResultOnceAsync(audit);

        File.WriteAllText(_layout.ResultPath,
            """{"requestId":"fedcba9876543210fedcba9876543210","fromVersion":"1.1.0","toVersion":"1.2.0","outcome":"applied","reason":"installed","finishedAt":"x","signatureVerified":true,"log":""}""");
        await Service("1.1.0").ReportResultOnceAsync(audit);

        Assert.Equal([(AuditActionType.UpdateFailed, false), (AuditActionType.UpdateApplied, false)], audit.Entries.Select(e => (e.Action, e.Success)));
    }

    [Fact]
    public void A_result_that_is_not_json_or_too_large_is_ignored()
    {
        File.WriteAllText(_layout.ResultPath, "not json");
        Assert.Null(Service().ReadLastResult());

        File.WriteAllText(_layout.ResultPath, new string(' ', 70_000));
        Assert.Null(Service().ReadLastResult());
    }

    [Fact]
    public void Staged_names_are_only_the_ones_the_service_makes()
    {
        Assert.True(SoftwareUpdateService.IsPackageName("modularca-1.2.0-linux-x64.tar.gz"));
        Assert.True(SoftwareUpdateService.IsPackageName("modularca-0.4.8-rc.1-linux-x64.tar.gz"));
        foreach (var name in new[] { "../modularca-1.2.0-linux-x64.tar.gz", "modularca-1.2.0-linux-x64.tar.gz/x", "x\\modularca-1.2.0-linux-x64.tar.gz",
                     "modularca-01.2.0-linux-x64.tar.gz", "modularca-1.2.0-win-x64.zip", "modularca-1.2-linux-x64.tar.gz", "" })
            Assert.False(SoftwareUpdateService.IsPackageName(name), name);
    }

    private void Sign(string path, string version) => SignedPackage.Append(path, null, version, SignedPackage.LinuxX64, _private, _public);

    private static void FlipByte(string path, long offset)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite);
        stream.Seek(offset, SeekOrigin.Begin);
        var b = stream.ReadByte();
        stream.Seek(offset, SeekOrigin.Begin);
        stream.WriteByte((byte)(b ^ 0x01));
    }

    private static void BreakSignature(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var trailer = SignedPackage.ParsePayload(SignedPackage.ReadMember(bytes.AsSpan(bytes.Length - SignedPackage.TrailerLength))!)!;
        var signature = trailer.Signature.ToArray();
        signature[0] ^= 0x01;
        File.WriteAllBytes(path, [.. bytes[..^SignedPackage.TrailerLength], .. SignedPackage.BuildMember(SignedPackage.BuildPayload(trailer with { Signature = signature }))]);
    }

    /// <summary>An audit log that keeps the action, success and details of each entry.</summary>
    private sealed class Recorder : ModularCA.Shared.Interfaces.IAuditService
    {
        public List<(string Action, bool Success, object? Details)> Entries { get; } = [];

        public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
            string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
        {
            Entries.Add((actionType, success, details));
            return Task.CompletedTask;
        }
    }

    /// <summary>A read-only stream of <c>length</c> bytes of one value, so a large upload costs no memory.</summary>
    private sealed class RepeatingStream(long length) : Stream
    {
        private long _position;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => length;
        public override long Position { get => _position; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count)
        {
            var n = (int)Math.Min(count, length - _position);
            buffer.AsSpan(offset, n).Fill(0x5a);
            _position += n;
            return n;
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
