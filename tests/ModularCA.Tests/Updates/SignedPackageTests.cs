using System.Formats.Tar;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Updates;

/// <summary>
/// The signed package: a <c>.tar.gz</c> with a fixed-length trailer member at its end that signs
/// the archive's length, SHA-256, version and platform. Each way a package can be wrong is refused
/// with its own code, a <c>SHA256SUMS</c> signature by the same key cannot stand in for a package
/// signature, and the file is still a gzip stream a tar reader takes as it is.
/// </summary>
public sealed class SignedPackageTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("mca-package-").FullName;
    private readonly MLDsaPrivateKeyParameters _private;
    private readonly MLDsaPublicKeyParameters _public;

    public SignedPackageTests()
    {
        (_private, _public) = NewKey();
    }

    /// <summary>Removes the working directory.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>A throwaway ML-DSA-65 key pair.</summary>
    internal static (MLDsaPrivateKeyParameters Private, MLDsaPublicKeyParameters Public) NewKey()
    {
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_65));
        var pair = generator.GenerateKeyPair();
        return ((MLDsaPrivateKeyParameters)pair.Private, (MLDsaPublicKeyParameters)pair.Public);
    }

    /// <summary>Writes a real <c>.tar.gz</c> holding one directory and a few files.</summary>
    internal static void WriteTarGz(string path, string top = "modularca-9.9.9-linux-x64")
    {
        using var file = File.Create(path);
        using var gzip = new GZipStream(file, CompressionLevel.Optimal);
        using var tar = new TarWriter(gzip, TarEntryFormat.Pax);
        tar.WriteEntry(new PaxTarEntry(TarEntryType.Directory, top + "/"));
        foreach (var (name, body) in new[] { ("install.sh", "#!/bin/bash\necho hi\n"), ("VERSION", "9.9.9\n"), ("payload.bin", new string('x', 70000)) })
        {
            var entry = new PaxTarEntry(TarEntryType.RegularFile, $"{top}/{name}") { DataStream = new MemoryStream(Encoding.ASCII.GetBytes(body)) };
            tar.WriteEntry(entry);
        }
    }

    private string Signed(string version = "9.9.9")
    {
        var path = Path.Combine(_dir, $"p-{Guid.NewGuid():N}.tar.gz");
        WriteTarGz(path);
        SignedPackage.Append(path, null, version, SignedPackage.LinuxX64, _private, _public);
        return path;
    }

    private static void Flip(string path, long offset)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite);
        stream.Seek(offset, SeekOrigin.Begin);
        var b = stream.ReadByte();
        stream.Seek(offset, SeekOrigin.Begin);
        stream.WriteByte((byte)(b ^ 0x01));
    }

    [Fact]
    public void A_signed_package_verifies_and_says_what_it_is()
    {
        var path = Signed("0.4.8-rc.1");

        var result = SignedPackage.Verify(path, _public, SignedPackage.LinuxX64);

        Assert.True(result.Verified, result.Message);
        Assert.Equal("0.4.8-rc.1", result.Trailer!.Version);
        Assert.Equal(SignedPackage.LinuxX64, result.Trailer.Platform);
        Assert.Equal(new FileInfo(path).Length - SignedPackage.TrailerLength, result.Trailer.Length);
        Assert.Equal(ReleaseSignature.Fingerprint(_public), result.Trailer.KeyFingerprint);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path))), result.FileSha256);
    }

    [Fact]
    public void The_trailer_is_a_fixed_length_stored_gzip_member()
    {
        var path = Signed();
        var bytes = File.ReadAllBytes(path);
        var member = bytes.AsSpan(bytes.Length - SignedPackage.TrailerLength);

        Assert.Equal(6167, SignedPackage.TrailerLength);
        Assert.Equal([0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x01, 0x00, 0x18, 0xff, 0xe7], member[..15].ToArray());
        using var gzip = new GZipStream(new MemoryStream(member.ToArray()), CompressionMode.Decompress);
        using var text = new MemoryStream();
        gzip.CopyTo(text);
        Assert.Equal(SignedPackage.PayloadLength, text.Length);
        Assert.StartsWith(SignedPackage.Magic + "\nversion=9.9.9\nplatform=linux-x64\nlength=", Encoding.UTF8.GetString(text.ToArray()));
    }

    [Fact]
    public void A_signed_package_is_still_a_tar_gz_a_reader_takes_as_it_is()
    {
        var path = Signed();

        using var file = File.OpenRead(path);
        using var gzip = new GZipStream(file, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        var names = new List<string>();
        while (tar.GetNextEntry() is { } entry)
            names.Add(entry.Name);

        Assert.Equal(["modularca-9.9.9-linux-x64/", "modularca-9.9.9-linux-x64/install.sh", "modularca-9.9.9-linux-x64/VERSION", "modularca-9.9.9-linux-x64/payload.bin"], names);
    }

    [Fact]
    public void A_file_without_a_trailer_is_unsigned()
    {
        var path = Path.Combine(_dir, "plain.tar.gz");
        WriteTarGz(path);

        Assert.Equal(SignedPackage.Codes.Unsigned, SignedPackage.Verify(path, _public).Code);

        var tiny = Path.Combine(_dir, "tiny");
        File.WriteAllBytes(tiny, [1, 2, 3]);
        Assert.Equal(SignedPackage.Codes.Unsigned, SignedPackage.Verify(tiny, _public).Code);
    }

    [Fact]
    public void A_truncated_trailer_is_unsigned()
    {
        var path = Signed();
        using (var stream = new FileStream(path, FileMode.Open))
            stream.SetLength(stream.Length - 1);

        Assert.Equal(SignedPackage.Codes.Unsigned, SignedPackage.Verify(path, _public).Code);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4096)]
    public void Bytes_after_the_trailer_are_refused(int extra)
    {
        var path = Signed();
        using (var stream = new FileStream(path, FileMode.Append))
            stream.Write(new byte[extra]);

        Assert.Equal(SignedPackage.Codes.TrailingBytes, SignedPackage.Verify(path, _public).Code);
    }

    [Fact]
    public void A_trailer_whose_length_is_not_what_precedes_it_is_refused()
    {
        var path = Signed();
        var bytes = File.ReadAllBytes(path);
        // The trailer moved behind one more byte of archive: still a well-formed member, wrong length.
        var moved = bytes[..^SignedPackage.TrailerLength].Append((byte)0).Concat(bytes[^SignedPackage.TrailerLength..]).ToArray();
        File.WriteAllBytes(path, moved);

        Assert.Equal(SignedPackage.Codes.LengthMismatch, SignedPackage.Verify(path, _public).Code);
    }

    [Fact]
    public void A_flipped_byte_in_the_archive_is_a_hash_mismatch()
    {
        var path = Signed();
        Flip(path, 100);

        Assert.Equal(SignedPackage.Codes.HashMismatch, SignedPackage.Verify(path, _public).Code);
    }

    [Fact]
    public void A_flipped_byte_in_the_signature_is_refused()
    {
        var path = Signed();
        var original = SignedPackage.Verify(path, _public).Trailer!;
        var forged = original with { Signature = original.Signature.ToArray() };
        forged.Signature[10] ^= 0x01;
        ReplaceTrailer(path, forged);

        Assert.Equal(SignedPackage.Codes.SignatureInvalid, SignedPackage.Verify(path, _public).Code);
    }

    [Fact]
    public void A_changed_version_under_the_same_signature_is_refused()
    {
        var path = Signed("1.0.0");
        var original = SignedPackage.Verify(path, _public).Trailer!;
        ReplaceTrailer(path, original with { Version = "9.0.0" });

        Assert.Equal(SignedPackage.Codes.SignatureInvalid, SignedPackage.Verify(path, _public).Code);
    }

    [Fact]
    public void A_flipped_byte_in_the_trailer_member_is_unsigned()
    {
        var path = Signed();
        Flip(path, new FileInfo(path).Length - 200);

        Assert.Equal(SignedPackage.Codes.Unsigned, SignedPackage.Verify(path, _public).Code);
    }

    [Fact]
    public void Another_key_is_refused_even_when_the_trailer_names_it()
    {
        var path = Signed();
        var (_, otherPublic) = NewKey();

        Assert.Equal(SignedPackage.Codes.WrongKey, SignedPackage.Verify(path, otherPublic).Code);

        // A trailer that names the verifying key but was signed by another.
        var original = SignedPackage.Verify(path, _public).Trailer!;
        ReplaceTrailer(path, original with { KeyFingerprint = ReleaseSignature.Fingerprint(otherPublic) });
        Assert.Equal(SignedPackage.Codes.SignatureInvalid, SignedPackage.Verify(path, otherPublic).Code);
    }

    [Fact]
    public void A_sha256sums_signature_by_the_same_key_is_not_a_package_signature()
    {
        var path = Path.Combine(_dir, "replay.tar.gz");
        WriteTarGz(path);
        var length = new FileInfo(path).Length;
        var sha = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));
        var message = SignedPackage.SignedMessage("9.9.9", SignedPackage.LinuxX64, length, sha);

        // The release workflow's SHA256SUMS signature: empty context, over the bytes it is given.
        var signer = new Org.BouncyCastle.Crypto.Signers.MLDsaSigner(_private.Parameters, deterministic: false);
        signer.Init(true, _private);
        signer.BlockUpdate(message, 0, message.Length);
        var emptyContext = signer.GenerateSignature();
        Assert.True(ReleaseSignature.Verify(_public, message, emptyContext));

        var trailer = new SignedPackage.Trailer("9.9.9", SignedPackage.LinuxX64, length, sha, ReleaseSignature.Fingerprint(_public), emptyContext);
        File.AppendAllBytes(path, SignedPackage.BuildMember(SignedPackage.BuildPayload(trailer)));

        Assert.Equal(SignedPackage.Codes.SignatureInvalid, SignedPackage.Verify(path, _public).Code);
        // And the other way: a package signature does not pass as a SHA256SUMS signature.
        Assert.False(ReleaseSignature.Verify(_public, message, SignedPackage.Sign(_private, message)));
    }

    [Fact]
    public void A_file_that_is_only_a_trailer_is_refused()
    {
        var path = Signed();
        var bytes = File.ReadAllBytes(path);
        var only = Path.Combine(_dir, "only-trailer");
        File.WriteAllBytes(only, bytes[^SignedPackage.TrailerLength..]);

        Assert.Equal(SignedPackage.Codes.EmptyPackage, SignedPackage.Verify(only, _public).Code);
    }

    [Fact]
    public void Another_platform_is_refused_when_one_is_required()
    {
        var path = Path.Combine(_dir, "win.tar.gz");
        WriteTarGz(path);
        SignedPackage.Append(path, null, "9.9.9", "win-x64", _private, _public);

        Assert.True(SignedPackage.Verify(path, _public).Verified);
        Assert.Equal(SignedPackage.Codes.PlatformMismatch, SignedPackage.Verify(path, _public, SignedPackage.LinuxX64).Code);
    }

    [Fact]
    public void A_package_is_signed_once()
    {
        var path = Signed();

        Assert.Throws<InvalidOperationException>(() => SignedPackage.Append(path, null, "9.9.9", SignedPackage.LinuxX64, _private, _public));

        using (var stream = new FileStream(path, FileMode.Append))
            stream.Write(new byte[10]);
        Assert.Throws<InvalidOperationException>(() => SignedPackage.Append(path, null, "9.9.9", SignedPackage.LinuxX64, _private, _public));
    }

    [Fact]
    public void Signing_to_another_file_leaves_the_archive_as_it_was()
    {
        var path = Path.Combine(_dir, "in.tar.gz");
        WriteTarGz(path);
        var before = File.ReadAllBytes(path);
        var output = Path.Combine(_dir, "out.tar.gz");

        SignedPackage.Append(path, output, "9.9.9", SignedPackage.LinuxX64, _private, _public);

        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.True(SignedPackage.Verify(output, _public).Verified);
    }

    [Theory]
    [InlineData("1.0.0\nkey=x")]
    [InlineData("")]
    [InlineData("../1.0.0")]
    public void A_field_that_could_change_the_trailer_s_lines_is_refused(string version)
        => Assert.Throws<ArgumentException>(() => SignedPackage.BuildPayload(
            new SignedPackage.Trailer(version, SignedPackage.LinuxX64, 1, new string('a', 64), new string('b', 64), [1])));

    [Fact]
    public void The_crc_is_gzip_s()
        => Assert.Equal(0xCBF43926u, SignedPackage.Crc32.Compute("123456789"u8));

    /// <summary>Replaces the trailer at the end of <paramref name="path"/> with one for <paramref name="trailer"/>, its signature as given.</summary>
    private static void ReplaceTrailer(string path, SignedPackage.Trailer trailer)
    {
        var bytes = File.ReadAllBytes(path);
        File.WriteAllBytes(path, [.. bytes[..^SignedPackage.TrailerLength], .. SignedPackage.BuildMember(SignedPackage.BuildPayload(trailer))]);
    }
}
