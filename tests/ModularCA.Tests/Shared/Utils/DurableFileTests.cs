using System.Security.AccessControl;
using System.Security.Principal;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// <see cref="DurableFile"/>: a restore wrote config files over the live ones in place, so a crash
/// part way left a truncated file. They are now replaced whole through a flushed temporary file
/// that carries the access of the file it replaces.
/// </summary>
public sealed class DurableFileTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"mca-durable-{Guid.NewGuid():N}");

    /// <summary>Creates a scratch directory.</summary>
    public DurableFileTests() => Directory.CreateDirectory(_dir);

    /// <summary>Removes the scratch directory.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void An_existing_file_is_replaced_whole_and_no_temporary_file_is_left()
    {
        var path = Path.Combine(_dir, "signer.yaml");
        File.WriteAllText(path, new string('o', 4096));

        var whole = DurableFile.WriteKeepingAccess(path, "new: true\n"u8.ToArray());

        Assert.True(whole);
        Assert.Equal("new: true\n", File.ReadAllText(path));
        Assert.Equal(["signer.yaml"], Directory.GetFiles(_dir).Select(Path.GetFileName));
    }

    [Fact]
    public void A_file_that_cannot_be_replaced_is_left_as_it_was_with_no_temporary_file()
    {
        var path = Path.Combine(_dir, "config.yaml");
        File.WriteAllText(path, "old\n");
        File.SetAttributes(path, File.GetAttributes(path) | FileAttributes.ReadOnly);
        try
        {
            try
            {
                DurableFile.WriteKeepingAccess(path, "new\n"u8.ToArray());
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                // Windows refuses to replace a read-only file; the old contents stay.
                Assert.Equal("old\n", File.ReadAllText(path));
            }
        }
        finally
        {
            File.SetAttributes(path, File.GetAttributes(path) & ~FileAttributes.ReadOnly);
        }

        Assert.Equal(["config.yaml"], Directory.GetFiles(_dir).Select(Path.GetFileName));
    }

    [Fact]
    public void A_new_file_is_created_owner_only()
    {
        var path = Path.Combine(_dir, "new.key");

        Assert.True(DurableFile.WriteKeepingAccess(path, [1, 2, 3]));

        Assert.Equal([1, 2, 3], File.ReadAllBytes(path));
        if (!OperatingSystem.IsWindows())
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
    }

    [Fact]
    public void Creating_a_file_that_exists_is_refused()
    {
        var path = Path.Combine(_dir, "taken");
        File.WriteAllText(path, "x");

        Assert.ThrowsAny<IOException>(() => DurableFile.WriteNewOwnerOnly(path, [1]));
        Assert.Equal("x", File.ReadAllText(path));
    }

    [Fact]
    public void The_replacement_keeps_the_mode_of_the_file_it_replaces_on_linux()
    {
        if (!OperatingSystem.IsLinux())
            return;
        var path = Path.Combine(_dir, "config.yaml");
        File.WriteAllText(path, "old\n");
        var groupRead = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
        File.SetUnixFileMode(path, groupRead);

        Assert.True(DurableFile.WriteKeepingAccess(path, "new\n"u8.ToArray()));

        Assert.Equal(groupRead, File.GetUnixFileMode(path));
        Assert.Equal("new\n", File.ReadAllText(path));
        Assert.True(DurableFile.FlushDirectory(_dir));
    }

    [Fact]
    public void The_replacement_keeps_the_access_list_of_the_file_it_replaces_on_windows()
    {
        if (!OperatingSystem.IsWindows())
            return;
        var path = Path.Combine(_dir, "config.yaml");
        File.WriteAllText(path, "old\n");
        // A rule the directory does not hand down: the replacement must carry the file's own list.
        var info = new FileInfo(path);
        var acl = info.GetAccessControl();
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        acl.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.Read, AccessControlType.Allow));
        info.SetAccessControl(acl);
        var before = info.GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access);

        Assert.True(DurableFile.WriteKeepingAccess(path, "new\n"u8.ToArray()));

        Assert.Equal(before, new FileInfo(path).GetAccessControl().GetSecurityDescriptorSddlForm(AccessControlSections.Access));
        Assert.Equal("new\n", File.ReadAllText(path));
    }

    [Fact]
    public void A_symbolic_link_is_written_through_and_stays_a_link()
    {
        var target = Path.Combine(_dir, "real.yaml");
        var link = Path.Combine(_dir, "link.yaml");
        File.WriteAllText(target, "old\n");
        try
        {
            File.CreateSymbolicLink(link, target);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Windows without the privilege to create links.
            return;
        }

        Assert.False(DurableFile.WriteKeepingAccess(link, "new\n"u8.ToArray()));

        Assert.NotNull(new FileInfo(link).LinkTarget);
        Assert.Equal("new\n", File.ReadAllText(target));
    }
}
