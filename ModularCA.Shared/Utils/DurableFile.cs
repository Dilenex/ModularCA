using System.Runtime.InteropServices;

namespace ModularCA.Shared.Utils;

/// <summary>
/// Writes a file so that a crash or a power loss leaves either the old contents or the new ones,
/// never a truncated file, and the new contents are on the disk when the call returns.
/// </summary>
/// <remarks>
/// <para>
/// An existing file is replaced by a temporary file in the same directory, written and flushed to
/// the disk, then renamed over it, and the directory is flushed so the rename itself survives. The
/// replacement keeps the access of the file it replaces: on Linux its owner, group and mode, on
/// Windows its ACL (<see cref="File.Replace(string, string, string?)"/> keeps the DACL).
/// </para>
/// <para>
/// Where that cannot be had, the file is rewritten in place and flushed, as before: a symbolic
/// link (a rename would replace the link with a file), a directory this account cannot create a
/// file in, and a group this account cannot give the new file. The last is a split install from
/// before 0.4.0, whose <c>config.yaml</c> carries the signer's group, which the node's account is
/// not a member of. An in-place rewrite keeps the file's access, but a crash while it runs can
/// leave the file truncated.
/// </para>
/// </remarks>
public static class DurableFile
{
    /// <summary>
    /// Writes <paramref name="contents"/> to <paramref name="path"/>. An existing file is replaced
    /// as the class describes, keeping its access; a file that does not exist yet is created
    /// owner-only. Either way the contents and the directory entry are flushed to the disk.
    /// </summary>
    /// <param name="path">The file to write.</param>
    /// <param name="contents">The new contents.</param>
    /// <returns>True when the file was replaced or created whole; false when it was rewritten in place.</returns>
    /// <exception cref="UnauthorizedAccessException">The file cannot be replaced (on Windows, a read-only file); it is as it was, and no temporary file is left.</exception>
    public static bool WriteKeepingAccess(string path, byte[] contents)
    {
        ArgumentNullException.ThrowIfNull(contents);
        var full = Path.GetFullPath(path);
        var directory = Path.GetDirectoryName(full)!;

        if (!File.Exists(full))
        {
            WriteNewOwnerOnly(full, contents);
            return true;
        }
        if (new FileInfo(full).LinkTarget != null)
        {
            RewriteInPlace(full, contents);
            return false;
        }

        var temp = Path.Combine(directory, $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
        if (!TryWriteReplacement(full, temp, contents))
        {
            TryDelete(temp);
            RewriteInPlace(full, contents);
            return false;
        }

        try
        {
            if (OperatingSystem.IsWindows())
                File.Replace(temp, full, null);
            else
                File.Move(temp, full, overwrite: true);
        }
        catch (IOException) when (OperatingSystem.IsWindows() && File.Exists(full))
        {
            // Held open without delete sharing: the file is as it was, so it is rewritten instead.
            TryDelete(temp);
            RewriteInPlace(full, contents);
            return false;
        }
        catch
        {
            // A read-only file, or a directory that refuses the rename: the file is as it was,
            // and the temporary file does not stay behind.
            TryDelete(temp);
            throw;
        }
        FlushDirectory(directory);
        return true;
    }

    /// <summary>
    /// Creates <paramref name="path"/>, which must not exist, owner-only from the moment it exists,
    /// writes <paramref name="contents"/>, and flushes the file and its directory to the disk.
    /// </summary>
    /// <param name="path">The file to create.</param>
    /// <param name="contents">Its contents.</param>
    /// <exception cref="IOException">The file exists already, or cannot be written.</exception>
    public static void WriteNewOwnerOnly(string path, byte[] contents)
    {
        ArgumentNullException.ThrowIfNull(contents);
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        using (var stream = new FileStream(path, options))
        {
            stream.Write(contents);
            stream.Flush(flushToDisk: true);
        }
        FileSecurityUtil.SetOwnerOnly(path);
        FlushDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
    }

    /// <summary>
    /// Flushes a directory's entries to the disk, so a file created or renamed in it survives a
    /// power loss. Linux only; elsewhere, and where the file system refuses, it does nothing.
    /// </summary>
    /// <param name="directory">The directory.</param>
    /// <returns>True when the directory was flushed.</returns>
    public static bool FlushDirectory(string directory)
    {
        if (!OperatingSystem.IsLinux())
            return false;
        try
        {
            var fd = Native.Open(directory, Native.ReadOnly);
            if (fd < 0)
                return false;
            try
            {
                return Native.Fsync(fd) == 0;
            }
            finally
            {
                Native.Close(fd);
            }
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or DllNotFoundException)
        {
            return false;
        }
    }

    /// <summary>
    /// Writes the replacement for <paramref name="target"/> to <paramref name="temp"/> with the
    /// target's access, flushed to the disk. False when that cannot be done; the caller then
    /// deletes whatever was written and rewrites the target in place.
    /// </summary>
    private static bool TryWriteReplacement(string target, string temp, byte[] contents)
    {
        try
        {
            var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
            if (OperatingSystem.IsWindows())
            {
                using var stream = new FileStream(temp, options);
                stream.Write(contents);
                stream.Flush(flushToDisk: true);
                return true;
            }
            if (!OperatingSystem.IsLinux() || !TryOwnerOf(target, out var uid, out var gid))
                return false;

            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using (var stream = new FileStream(temp, options))
            {
                if (Native.Chown(temp, uid, gid) != 0)
                    return false;
                File.SetUnixFileMode(temp, File.GetUnixFileMode(target));
                stream.Write(contents);
                stream.Flush(flushToDisk: true);
            }
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or EntryPointNotFoundException or DllNotFoundException)
        {
            return false;
        }
    }

    /// <summary>The owner and group of <paramref name="path"/>, read with <c>statx</c>; false when they cannot be read.</summary>
    private static bool TryOwnerOf(string path, out uint uid, out uint gid)
    {
        (uid, gid) = (0, 0);
        var buffer = new byte[Native.StatxSize];
        if (Native.Statx(Native.AtCurrentDirectory, path, 0, Native.StatxUid | Native.StatxGid, buffer) != 0)
            return false;
        var mask = BitConverter.ToUInt32(buffer, 0);
        if ((mask & (Native.StatxUid | Native.StatxGid)) != (Native.StatxUid | Native.StatxGid))
            return false;
        uid = BitConverter.ToUInt32(buffer, Native.StatxUidOffset);
        gid = BitConverter.ToUInt32(buffer, Native.StatxGidOffset);
        return true;
    }

    /// <summary>Truncates <paramref name="path"/>, writes <paramref name="contents"/> and flushes it to the disk; the file keeps its owner, group, mode and ACL.</summary>
    private static void RewriteInPlace(string path, byte[] contents)
    {
        using var stream = new FileStream(path, FileMode.Truncate, FileAccess.Write, FileShare.Read);
        stream.Write(contents);
        stream.Flush(flushToDisk: true);
    }

    /// <summary>Deletes <paramref name="path"/> when it exists; a failure is ignored.</summary>
    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    /// <summary>The Linux C library calls the class needs and .NET does not offer.</summary>
    private static class Native
    {
        /// <summary><c>AT_FDCWD</c>: a relative path is taken from the working directory.</summary>
        public const int AtCurrentDirectory = -100;

        /// <summary><c>O_RDONLY</c>.</summary>
        public const int ReadOnly = 0;

        /// <summary><c>STATX_UID</c>.</summary>
        public const uint StatxUid = 0x8;

        /// <summary><c>STATX_GID</c>.</summary>
        public const uint StatxGid = 0x10;

        /// <summary>The size of <c>struct statx</c>.</summary>
        public const int StatxSize = 256;

        /// <summary>The offset of <c>stx_uid</c> in <c>struct statx</c>.</summary>
        public const int StatxUidOffset = 20;

        /// <summary>The offset of <c>stx_gid</c> in <c>struct statx</c>.</summary>
        public const int StatxGidOffset = 24;

        [DllImport("libc", EntryPoint = "statx", SetLastError = true)]
        public static extern int Statx(int dirfd, [MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, int flags, uint mask, [Out] byte[] buffer);

        [DllImport("libc", EntryPoint = "chown", SetLastError = true)]
        public static extern int Chown([MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, uint owner, uint group);

        [DllImport("libc", EntryPoint = "open", SetLastError = true)]
        public static extern int Open([MarshalAs(UnmanagedType.LPUTF8Str)] string pathname, int flags);

        [DllImport("libc", EntryPoint = "fsync", SetLastError = true)]
        public static extern int Fsync(int fd);

        [DllImport("libc", EntryPoint = "close", SetLastError = true)]
        public static extern int Close(int fd);
    }
}
