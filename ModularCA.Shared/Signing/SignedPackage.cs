using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace ModularCA.Shared.Signing;

/// <summary>
/// A signed ModularCA package: an ordinary <c>.tar.gz</c> followed by a second gzip member, the
/// trailer, that carries the archive's length, its SHA-256, the version, the platform and an
/// ML-DSA signature over them. <c>tar xzf</c>, <c>gzip -t</c> and other readers take the file as
/// it is: tar stops at the archive's end-of-archive blocks and ignores what the second member
/// decompresses to.
/// <para>
/// The trailer member has a fixed length, <see cref="TrailerLength"/> bytes, so a verifier reads
/// the last bytes of the file and never parses the archive: a 10-byte gzip header (no name, no
/// time, OS 255), one stored deflate block (the byte <c>0x01</c>, LEN and NLEN), the
/// <see cref="PayloadLength"/>-byte payload, then CRC-32 and ISIZE. The payload is text, one
/// <c>key=value</c> per line in a fixed order after the magic line, padded with newlines:
/// </para>
/// <code>
/// ModularCA-Signed-Package-1
/// version=0.4.8
/// platform=linux-x64
/// length=&lt;bytes of the archive before the trailer&gt;
/// sha256=&lt;hex of those bytes&gt;
/// key=&lt;SHA-256 of the signing key's SubjectPublicKeyInfo&gt;
/// signature=&lt;base64 ML-DSA signature&gt;
/// </code>
/// <para>
/// The signature is over the magic, version, platform, length and sha256 lines
/// (<see cref="SignedMessage"/>), with the ML-DSA context string <see cref="Context"/>. A
/// <c>SHA256SUMS</c> signature by the same key is made with the empty context over other bytes, so
/// neither can stand for the other. The file name is part of nothing that is signed.
/// </para>
/// </summary>
public static partial class SignedPackage
{
    /// <summary>The first line of a trailer, and the format's name.</summary>
    public const string Magic = "ModularCA-Signed-Package-1";

    /// <summary>The ML-DSA context string a package signature is made with (FIPS 204, at most 255 bytes).</summary>
    public const string Context = "ModularCA-Signed-Package-1";

    /// <summary>The length of the trailer's text, padding included.</summary>
    public const int PayloadLength = 6144;

    /// <summary>The length of the trailer member: header 10, stored-block header 5, payload, CRC-32 and ISIZE 8.</summary>
    public const int TrailerLength = 10 + 5 + PayloadLength + 8;

    /// <summary>The platform of the Linux archive.</summary>
    public const string LinuxX64 = "linux-x64";

    /// <summary>NLEN of the stored block: the ones' complement of its length.</summary>
    private const int PayloadLengthComplement = PayloadLength ^ 0xFFFF;

    /// <summary>How far before the end a trailer followed by other bytes is looked for.</summary>
    private const int TrailingSearch = 1024 * 1024;

    /// <summary>The trailer member's gzip header: deflate, no flags, no time, no extra flags, OS unknown.</summary>
    private static readonly byte[] Header = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff];

    /// <summary>Why a package was not verified.</summary>
    public static class Codes
    {
        /// <summary>The file does not end in a trailer.</summary>
        public const string Unsigned = "unsigned";
        /// <summary>A trailer is followed by other bytes.</summary>
        public const string TrailingBytes = "trailing_bytes";
        /// <summary>The trailer's text is not of the format.</summary>
        public const string TrailerInvalid = "trailer_invalid";
        /// <summary>The file is nothing but a trailer.</summary>
        public const string EmptyPackage = "empty_package";
        /// <summary>The trailer's length is not the length of what comes before it.</summary>
        public const string LengthMismatch = "length_mismatch";
        /// <summary>The trailer names another signing key.</summary>
        public const string WrongKey = "wrong_key";
        /// <summary>The signature does not hold under the key.</summary>
        public const string SignatureInvalid = "signature_invalid";
        /// <summary>The archive's SHA-256 is not the trailer's.</summary>
        public const string HashMismatch = "hash_mismatch";
        /// <summary>The package is for another platform.</summary>
        public const string PlatformMismatch = "platform_mismatch";
    }

    /// <summary>What a trailer says.</summary>
    /// <param name="Version">The version of the archive.</param>
    /// <param name="Platform">Its platform, <c>linux-x64</c>.</param>
    /// <param name="Length">The bytes of the archive before the trailer.</param>
    /// <param name="Sha256">Their SHA-256, lowercase hex.</param>
    /// <param name="KeyFingerprint">The SHA-256 of the signing key's SubjectPublicKeyInfo.</param>
    /// <param name="Signature">The ML-DSA signature over <see cref="SignedMessage"/>.</param>
    public sealed record Trailer(string Version, string Platform, long Length, string Sha256, string KeyFingerprint, byte[] Signature);

    /// <summary>The outcome of <see cref="Verify"/>.</summary>
    /// <param name="Code">Null when verified; otherwise one of <see cref="Codes"/>.</param>
    /// <param name="Message">What was found, for a person.</param>
    /// <param name="Trailer">The trailer, when one could be read.</param>
    /// <param name="FileSha256">The SHA-256 of the whole file, when it was verified.</param>
    /// <param name="FileLength">The length of the whole file.</param>
    public sealed record Verification(string? Code, string Message, Trailer? Trailer, string? FileSha256, long FileLength)
    {
        /// <summary>Whether the package was verified.</summary>
        public bool Verified => Code == null;
    }

    [GeneratedRegex(@"^[0-9A-Za-z][0-9A-Za-z.+\-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex VersionForm();

    [GeneratedRegex(@"^[a-z0-9][a-z0-9\-]{0,31}$", RegexOptions.CultureInvariant)]
    private static partial Regex PlatformForm();

    [GeneratedRegex(@"^(0|[1-9][0-9]{0,17})$", RegexOptions.CultureInvariant)]
    private static partial Regex LengthForm();

    [GeneratedRegex(@"^[0-9a-f]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex HexForm();

    /// <summary>The bytes a package signature is made over.</summary>
    /// <param name="version">The version.</param>
    /// <param name="platform">The platform.</param>
    /// <param name="length">The archive's length.</param>
    /// <param name="sha256">The archive's SHA-256, lowercase hex.</param>
    public static byte[] SignedMessage(string version, string platform, long length, string sha256)
        => Encoding.UTF8.GetBytes($"{Magic}\nversion={version}\nplatform={platform}\nlength={length}\nsha256={sha256}\n");

    /// <summary>Signs <paramref name="message"/> with the package context.</summary>
    /// <param name="privateKey">The release key's private half.</param>
    /// <param name="message">The bytes of <see cref="SignedMessage"/>.</param>
    public static byte[] Sign(MLDsaPrivateKeyParameters privateKey, byte[] message)
    {
        var signer = new MLDsaSigner(privateKey.Parameters, deterministic: false);
        signer.Init(true, new ParametersWithContext(privateKey, Encoding.ASCII.GetBytes(Context)));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    /// <summary>Whether <paramref name="signature"/> is the key's signature over <paramref name="message"/> with the package context; never throws.</summary>
    /// <param name="publicKey">The verifying key.</param>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The signature.</param>
    public static bool VerifySignature(MLDsaPublicKeyParameters publicKey, byte[] message, byte[] signature)
    {
        try
        {
            var verifier = new MLDsaSigner(publicKey.Parameters, deterministic: false);
            verifier.Init(false, new ParametersWithContext(publicKey, Encoding.ASCII.GetBytes(Context)));
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>The trailer's text for <paramref name="trailer"/>, padded with newlines to <see cref="PayloadLength"/>.</summary>
    /// <exception cref="ArgumentException">A field is not of the format, or the text does not fit.</exception>
    public static byte[] BuildPayload(Trailer trailer)
    {
        ArgumentNullException.ThrowIfNull(trailer);
        if (!VersionForm().IsMatch(trailer.Version) || !PlatformForm().IsMatch(trailer.Platform) || trailer.Length < 0
            || !HexForm().IsMatch(trailer.Sha256) || !HexForm().IsMatch(trailer.KeyFingerprint))
            throw new ArgumentException("A trailer field is not of the format.", nameof(trailer));
        var text = Encoding.UTF8.GetBytes(
            $"{Magic}\nversion={trailer.Version}\nplatform={trailer.Platform}\nlength={trailer.Length}\nsha256={trailer.Sha256}\n"
            + $"key={trailer.KeyFingerprint}\nsignature={Convert.ToBase64String(trailer.Signature)}\n");
        if (text.Length > PayloadLength)
            throw new ArgumentException("The trailer does not fit its fixed length.", nameof(trailer));
        var payload = new byte[PayloadLength];
        text.CopyTo(payload, 0);
        payload.AsSpan(text.Length).Fill((byte)'\n');
        return payload;
    }

    /// <summary>The whole trailer member for <paramref name="payload"/>, <see cref="TrailerLength"/> bytes.</summary>
    /// <param name="payload">The padded text, <see cref="PayloadLength"/> bytes.</param>
    public static byte[] BuildMember(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        if (payload.Length != PayloadLength)
            throw new ArgumentException($"The payload must be {PayloadLength} bytes.", nameof(payload));
        var member = new byte[TrailerLength];
        Header.CopyTo(member, 0);
        member[10] = 0x01;
        WriteUInt16(member, 11, PayloadLength);
        WriteUInt16(member, 13, PayloadLengthComplement);
        payload.CopyTo(member, 15);
        WriteUInt32(member, 15 + PayloadLength, Crc32.Compute(payload));
        WriteUInt32(member, 19 + PayloadLength, PayloadLength);
        return member;
    }

    /// <summary>The payload of <paramref name="member"/> when it is a well-formed trailer member; null otherwise.</summary>
    /// <param name="member">Exactly <see cref="TrailerLength"/> bytes.</param>
    public static byte[]? ReadMember(ReadOnlySpan<byte> member)
    {
        if (member.Length != TrailerLength || !member[..10].SequenceEqual(Header) || member[10] != 0x01
            || ReadUInt16(member, 11) != PayloadLength || ReadUInt16(member, 13) != PayloadLengthComplement
            || ReadUInt32(member, 19 + PayloadLength) != PayloadLength)
            return null;
        var payload = member.Slice(15, PayloadLength).ToArray();
        return ReadUInt32(member, 15 + PayloadLength) == Crc32.Compute(payload) ? payload : null;
    }

    /// <summary>Reads the trailer's text; null when it is not of the format.</summary>
    /// <param name="payload">The padded text.</param>
    public static Trailer? ParsePayload(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        string text;
        try
        {
            text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(payload);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
        var lines = text.Split('\n');
        string[] keys = ["version", "platform", "length", "sha256", "key", "signature"];
        if (lines.Length < keys.Length + 1 || lines[0] != Magic)
            return null;
        if (lines.Skip(keys.Length + 1).Any(l => l.Length != 0))
            return null;
        var values = new string[keys.Length];
        for (var i = 0; i < keys.Length; i++)
        {
            var prefix = keys[i] + "=";
            if (!lines[i + 1].StartsWith(prefix, StringComparison.Ordinal))
                return null;
            values[i] = lines[i + 1][prefix.Length..];
        }
        if (!VersionForm().IsMatch(values[0]) || !PlatformForm().IsMatch(values[1]) || !LengthForm().IsMatch(values[2])
            || !HexForm().IsMatch(values[3]) || !HexForm().IsMatch(values[4]))
            return null;
        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(values[5]);
        }
        catch (FormatException)
        {
            return null;
        }
        if (signature.Length == 0 || Convert.ToBase64String(signature) != values[5])
            return null;
        return new Trailer(values[0], values[1], long.Parse(values[2]), values[3], values[4], signature);
    }

    /// <summary>
    /// What the end of the file at <paramref name="path"/> holds: the trailer, or the reason there
    /// is none. Reads the last <see cref="TrailerLength"/> bytes, and only when they are not a
    /// trailer member, up to a mebibyte before them to tell trailing bytes from no trailer at all.
    /// </summary>
    /// <param name="path">The package.</param>
    /// <param name="trailer">The trailer read, when the code is null.</param>
    /// <returns>Null when the file ends in a readable trailer; otherwise a code of <see cref="Codes"/>.</returns>
    public static string? Inspect(string path, out Trailer? trailer)
    {
        trailer = null;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var length = stream.Length;
        if (length < TrailerLength)
            return Codes.Unsigned;
        var tail = new byte[TrailerLength];
        stream.Seek(length - TrailerLength, SeekOrigin.Begin);
        stream.ReadExactly(tail);
        var payload = ReadMember(tail);
        if (payload == null)
            return HasTrailerBefore(stream, length) ? Codes.TrailingBytes : Codes.Unsigned;
        trailer = ParsePayload(payload);
        if (trailer == null)
            return Codes.TrailerInvalid;
        return length == TrailerLength ? Codes.EmptyPackage : null;
    }

    /// <summary>Whether a well-formed trailer member starts somewhere in the last mebibyte before the final <see cref="TrailerLength"/> bytes.</summary>
    private static bool HasTrailerBefore(FileStream stream, long length)
    {
        var start = Math.Max(0, length - TrailerLength - TrailingSearch);
        var window = new byte[length - start];
        stream.Seek(start, SeekOrigin.Begin);
        stream.ReadExactly(window);
        for (var i = window.Length - TrailerLength - 1; i >= 0; i--)
        {
            if (window[i] == 0x1f && window[i + 1] == 0x8b && ReadMember(window.AsSpan(i, TrailerLength)) != null)
                return true;
        }
        return false;
    }

    /// <summary>
    /// Verifies the package at <paramref name="path"/> under <paramref name="publicKey"/>: a trailer
    /// at the end and nothing after it, a length equal to what precedes it, the key the trailer
    /// names, the signature, then the archive's SHA-256, read as a stream. With
    /// <paramref name="platform"/>, the trailer must name that platform.
    /// </summary>
    /// <param name="path">The package.</param>
    /// <param name="publicKey">The key a signature must hold under.</param>
    /// <param name="platform">The platform required, or null for any.</param>
    public static Verification Verify(string path, MLDsaPublicKeyParameters publicKey, string? platform = null)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        var fileLength = new FileInfo(path).Length;
        var code = Inspect(path, out var trailer);
        switch (code)
        {
            case Codes.Unsigned:
                return new Verification(code, "The file is not a signed ModularCA package: it does not end in a package trailer.", null, null, fileLength);
            case Codes.TrailingBytes:
                return new Verification(code, "The package's trailer is followed by other bytes. Use the file as it was released.", null, null, fileLength);
            case Codes.TrailerInvalid:
                return new Verification(code, "The package's trailer is not of the format this build reads.", null, null, fileLength);
            case Codes.EmptyPackage:
                return new Verification(code, "The file holds a package trailer and no archive.", trailer, null, fileLength);
        }
        if (trailer!.Length != fileLength - TrailerLength)
            return new Verification(Codes.LengthMismatch, $"The trailer says the archive is {trailer.Length} bytes; {fileLength - TrailerLength} come before it.", trailer, null, fileLength);
        var fingerprint = ReleaseSignature.Fingerprint(publicKey);
        if (!string.Equals(trailer.KeyFingerprint, fingerprint, StringComparison.Ordinal))
            return new Verification(Codes.WrongKey, $"The package names the signing key {trailer.KeyFingerprint}, not {fingerprint}.", trailer, null, fileLength);
        if (!VerifySignature(publicKey, SignedMessage(trailer.Version, trailer.Platform, trailer.Length, trailer.Sha256), trailer.Signature))
            return new Verification(Codes.SignatureInvalid, $"The package's signature does not hold under the key {fingerprint}. Do not install it.", trailer, null, fileLength);

        string archiveSha256, fileSha256;
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16))
        using (var archive = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        using (var whole = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            var buffer = new byte[1 << 16];
            long remaining = trailer.Length;
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                var forArchive = (int)Math.Min(read, Math.Max(0, remaining));
                if (forArchive > 0)
                    archive.AppendData(buffer, 0, forArchive);
                remaining -= read;
                whole.AppendData(buffer, 0, read);
            }
            archiveSha256 = Convert.ToHexStringLower(archive.GetHashAndReset());
            fileSha256 = Convert.ToHexStringLower(whole.GetHashAndReset());
        }
        if (!string.Equals(archiveSha256, trailer.Sha256, StringComparison.Ordinal))
            return new Verification(Codes.HashMismatch, $"The archive's SHA-256 is {archiveSha256}, and the signed trailer says {trailer.Sha256}. Do not install it.", trailer, null, fileLength);
        if (platform != null && !string.Equals(trailer.Platform, platform, StringComparison.Ordinal))
            return new Verification(Codes.PlatformMismatch, $"The package is for {trailer.Platform}, not {platform}.", trailer, null, fileLength);
        return new Verification(null, $"Signed ModularCA package {trailer.Version} for {trailer.Platform}, key {fingerprint}.", trailer, fileSha256, fileLength);
    }

    /// <summary>
    /// Signs the archive at <paramref name="source"/> and appends the trailer: to the file itself, or
    /// to a copy at <paramref name="output"/>. Refuses a file that already ends in a trailer, or
    /// holds one followed by other bytes.
    /// </summary>
    /// <param name="source">The archive.</param>
    /// <param name="output">Where the signed package goes; the archive itself when null.</param>
    /// <param name="version">The version to sign.</param>
    /// <param name="platform">The platform to sign.</param>
    /// <param name="privateKey">The signing key.</param>
    /// <param name="publicKey">Its public half, for the fingerprint.</param>
    /// <returns>The trailer appended.</returns>
    /// <exception cref="InvalidOperationException">The file already carries a trailer.</exception>
    public static Trailer Append(string source, string? output, string version, string platform,
        MLDsaPrivateKeyParameters privateKey, MLDsaPublicKeyParameters publicKey)
    {
        if (Inspect(source, out _) is not Codes.Unsigned)
            throw new InvalidOperationException($"{source} already carries a package trailer; sign the archive as it was built.");
        long length;
        string sha256;
        using (var stream = File.OpenRead(source))
        {
            length = stream.Length;
            sha256 = Convert.ToHexStringLower(SHA256.HashData(stream));
        }
        var signature = Sign(privateKey, SignedMessage(version, platform, length, sha256));
        var trailer = new Trailer(version, platform, length, sha256, ReleaseSignature.Fingerprint(publicKey), signature);
        var member = BuildMember(BuildPayload(trailer));
        var target = source;
        if (output != null)
        {
            File.Copy(source, output, overwrite: false);
            target = output;
        }
        using (var stream = new FileStream(target, FileMode.Append, FileAccess.Write, FileShare.None))
        {
            stream.Write(member);
            stream.Flush(flushToDisk: true);
        }
        return trailer;
    }

    /// <summary>Writes a little-endian 16-bit value.</summary>
    private static void WriteUInt16(byte[] b, int at, int v) { b[at] = (byte)v; b[at + 1] = (byte)(v >> 8); }

    /// <summary>Writes a little-endian 32-bit value.</summary>
    private static void WriteUInt32(byte[] b, int at, uint v) { b[at] = (byte)v; b[at + 1] = (byte)(v >> 8); b[at + 2] = (byte)(v >> 16); b[at + 3] = (byte)(v >> 24); }

    /// <summary>Reads a little-endian 16-bit value.</summary>
    private static int ReadUInt16(ReadOnlySpan<byte> b, int at) => b[at] | (b[at + 1] << 8);

    /// <summary>Reads a little-endian 32-bit value.</summary>
    private static uint ReadUInt32(ReadOnlySpan<byte> b, int at) => (uint)(b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] << 24));

    /// <summary>CRC-32 as gzip uses it (IEEE 802.3, reflected, polynomial 0xEDB88320).</summary>
    internal static class Crc32
    {
        private static readonly uint[] Table = BuildTable();

        /// <summary>The table for one byte at a time.</summary>
        private static uint[] BuildTable()
        {
            var table = new uint[256];
            for (uint n = 0; n < 256; n++)
            {
                var c = n;
                for (var k = 0; k < 8; k++)
                    c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
                table[n] = c;
            }
            return table;
        }

        /// <summary>The CRC-32 of <paramref name="data"/>.</summary>
        public static uint Compute(ReadOnlySpan<byte> data)
        {
            var crc = 0xFFFFFFFFu;
            foreach (var b in data)
                crc = Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
            return crc ^ 0xFFFFFFFFu;
        }
    }
}
