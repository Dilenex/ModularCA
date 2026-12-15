using ModularCA.Shared.Signing;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;

namespace ModularCA.API.Startup;

/// <summary>
/// <c>--sign-package</c> and <c>--verify-package</c>: the trailer that makes a release archive a
/// signed package (<see cref="SignedPackage"/>). The release workflow signs the Linux archive with
/// the release key; the console, the host helper and an operator verify it with the key built into
/// the binary. Like <c>--verify-release</c>, both read only the named files and run before any
/// configuration is loaded.
/// <para>
/// Exit codes of <c>--verify-package</c>: 0 verified; 1 a usage error or a file that cannot be
/// read; 2 the file is not signed (no trailer); 3 the package is refused (a trailer that is
/// malformed or followed by other bytes, a wrong length, another key, a bad signature, a changed
/// archive). <c>--sign-package</c> exits 0 when it signed and 1 otherwise.
/// </para>
/// </summary>
public static class PackageSignatureCommand
{
    /// <summary>The flag that verifies a signed package and prints what its trailer says.</summary>
    public const string VerifyFlag = "--verify-package";

    /// <summary>The flag that signs a release archive, for the release workflow.</summary>
    public const string SignFlag = "--sign-package";

    /// <summary>The flag naming the version to sign.</summary>
    public const string VersionFlag = "--version";

    /// <summary>The flag naming the platform to sign; <c>linux-x64</c> by default.</summary>
    public const string PlatformFlag = "--platform";

    /// <summary>The flag naming where the signed package is written; the archive is signed in place without it.</summary>
    public const string OutFlag = "--out";

    /// <summary>Exit code: verified, or signed.</summary>
    public const int Verified = 0;

    /// <summary>Exit code: a usage error or a file that cannot be read.</summary>
    public const int UsageOrIo = 1;

    /// <summary>Exit code: the file is not a signed package.</summary>
    public const int Unsigned = 2;

    /// <summary>Exit code: the package is refused.</summary>
    public const int Refused = 3;

    /// <summary>Whether the command line names either flag.</summary>
    /// <param name="args">The command line.</param>
    public static bool IsNamedIn(IReadOnlyList<string> args)
        => args.Any(a => string.Equals(a, VerifyFlag, StringComparison.OrdinalIgnoreCase)
                      || string.Equals(a, SignFlag, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Runs the command the line names and returns its exit code (see the class). A verified package
    /// prints <c>verified: ...</c> then one <c>key=value</c> line each for version, platform,
    /// sha256 (of the whole file), archive-sha256, archive-length and key.
    /// </summary>
    /// <param name="args">The command line.</param>
    /// <param name="output">Where the verdict goes.</param>
    /// <param name="error">Where a refusal goes.</param>
    /// <param name="publicKey">The key to hold a signature to; the built-in one when null.</param>
    public static int Run(IReadOnlyList<string> args, TextWriter output, TextWriter error, MLDsaPublicKeyParameters? publicKey = null)
    {
        var signing = args.Any(a => string.Equals(a, SignFlag, StringComparison.OrdinalIgnoreCase));
        var flag = signing ? SignFlag : VerifyFlag;
        var at = args.ToList().FindIndex(a => string.Equals(a, flag, StringComparison.OrdinalIgnoreCase));
        var rest = args.Skip(at + 1).ToList();

        if (!TakeValue(rest, ReleaseSignatureCommand.PublicKeyFlag, error, out var keyPath)
            || !TakeValue(rest, VersionFlag, error, out var version)
            || !TakeValue(rest, PlatformFlag, error, out var platform)
            || !TakeValue(rest, OutFlag, error, out var outPath))
            return UsageOrIo;
        if (rest.Count != 1 || rest[0].StartsWith("--", StringComparison.Ordinal) || (!signing && (version != null || outPath != null || platform != null))
            || (signing && version == null))
        {
            error.WriteLine($"Usage: {VerifyFlag} <package.tar.gz> [{ReleaseSignatureCommand.PublicKeyFlag} <pem>]   or   {SignFlag} <archive.tar.gz> {VersionFlag} <version> [{PlatformFlag} <platform>] [{OutFlag} <file>]");
            return UsageOrIo;
        }
        var path = rest[0];

        try
        {
            if (keyPath != null)
            {
                using var reader = new StreamReader(keyPath);
                publicKey = new PemReader(reader).ReadObject() as MLDsaPublicKeyParameters
                    ?? throw new InvalidOperationException($"{keyPath} is not a PEM ML-DSA public key.");
            }
            publicKey ??= ReleaseSignatureCommand.BuiltInPublicKey();
            var fingerprint = ReleaseSignature.Fingerprint(publicKey);

            if (signing)
                return Sign(path, outPath, version!, platform ?? SignedPackage.LinuxX64, publicKey, output, error);

            var result = SignedPackage.Verify(path, publicKey);
            if (!result.Verified)
            {
                error.WriteLine($"NOT VERIFIED ({result.Code}): {result.Message}");
                return result.Code == SignedPackage.Codes.Unsigned ? Unsigned : Refused;
            }
            var trailer = result.Trailer!;
            output.WriteLine(keyPath != null
                ? $"verified: {path} is signed by the key given with {ReleaseSignatureCommand.PublicKeyFlag}, {fingerprint}. It is not checked against the built-in release key."
                : $"verified: {path} is signed by the ModularCA release key {fingerprint}.");
            output.WriteLine($"version={trailer.Version}");
            output.WriteLine($"platform={trailer.Platform}");
            output.WriteLine($"sha256={result.FileSha256}");
            output.WriteLine($"archive-sha256={trailer.Sha256}");
            output.WriteLine($"archive-length={trailer.Length}");
            output.WriteLine($"key={trailer.KeyFingerprint}");
            return Verified;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or FormatException or ArgumentException)
        {
            error.WriteLine($"{(signing ? "not signed" : "not verified")}: {ex.Message}");
            return UsageOrIo;
        }
    }

    /// <summary>Signs the archive with the key in <c>MODULARCA_RELEASE_KEY</c>, which must be the private half of <paramref name="publicKey"/>.</summary>
    private static int Sign(string path, string? outPath, string version, string platform, MLDsaPublicKeyParameters publicKey, TextWriter output, TextWriter error)
    {
        var pem = Environment.GetEnvironmentVariable(ReleaseSignatureCommand.KeyVariable);
        if (string.IsNullOrWhiteSpace(pem))
        {
            error.WriteLine($"{ReleaseSignatureCommand.KeyVariable} is not set, so nothing was signed.");
            return UsageOrIo;
        }
        MLDsaPrivateKeyParameters privateKey;
        using (var reader = new StringReader(pem))
            privateKey = new PemReader(reader).ReadObject() as MLDsaPrivateKeyParameters
                ?? throw new InvalidOperationException("The key is not an unencrypted PKCS#8 PEM ML-DSA private key.");
        var probe = "ModularCA package key check"u8.ToArray();
        if (!SignedPackage.VerifySignature(publicKey, probe, SignedPackage.Sign(privateKey, probe)))
        {
            error.WriteLine($"The key in {ReleaseSignatureCommand.KeyVariable} is not the release key this build verifies with ({ReleaseSignature.Fingerprint(publicKey)}), so nothing was written.");
            return UsageOrIo;
        }
        var trailer = SignedPackage.Append(path, outPath, version, platform, privateKey, publicKey);
        output.WriteLine($"signed: {outPath ?? path} carries version {trailer.Version} for {trailer.Platform}, archive SHA-256 {trailer.Sha256}, key {trailer.KeyFingerprint}.");
        return Verified;
    }

    /// <summary>Removes <paramref name="name"/> and its value from <paramref name="rest"/>; false, with a message, when the value is missing or the flag is repeated.</summary>
    private static bool TakeValue(List<string> rest, string name, TextWriter error, out string? value)
    {
        value = null;
        var at = rest.FindIndex(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));
        if (at < 0)
            return true;
        if (at + 1 >= rest.Count || rest.FindLastIndex(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase)) != at)
        {
            error.WriteLine($"{name} needs exactly one value.");
            return false;
        }
        value = rest[at + 1];
        rest.RemoveRange(at, 2);
        return true;
    }
}
