using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace ModularCA.API.Startup;

/// <summary>
/// <c>--verify-release</c> and <c>--sign-release</c>: the signature over a release's
/// <c>SHA256SUMS</c> file. The signature is pure ML-DSA-65 with an empty context over the file's
/// bytes, which is what <c>openssl pkeyutl -sign</c> and <c>-verify</c> of OpenSSL 3.5 make and
/// check, so a host with that OpenSSL needs no ModularCA binary to verify, and a host without it
/// can use an installed one. The public key is built into the binary; the private key exists
/// only as a secret of the release workflow.
/// </summary>
public static class ReleaseSignatureCommand
{
    /// <summary>The flag that verifies a <c>SHA256SUMS</c> file and, optionally, files against it.</summary>
    public const string VerifyFlag = "--verify-release";

    /// <summary>The flag that signs a <c>SHA256SUMS</c> file, for the release workflow.</summary>
    public const string SignFlag = "--sign-release";

    /// <summary>The flag naming the signature file; the signed file's name plus <c>.sig</c> by default.</summary>
    public const string SignatureFlag = "--signature";

    /// <summary>
    /// The flag naming a public key file (PEM) to use in place of the built-in one: for a release
    /// signed with a later key than this binary knows. Whoever passes it vouches for that key.
    /// </summary>
    public const string PublicKeyFlag = "--public-key";

    /// <summary>The environment variable that holds the private key as unencrypted PKCS#8 PEM.</summary>
    public const string KeyVariable = "MODULARCA_RELEASE_KEY";

    /// <summary>The name of the built-in public key resource.</summary>
    public const string PublicKeyResource = "ModularCA.ReleaseSigning.PublicKey";

    /// <summary>Whether the command line names either flag.</summary>
    /// <param name="args">The command line.</param>
    public static bool IsNamedIn(IReadOnlyList<string> args)
        => args.Any(a => string.Equals(a, VerifyFlag, StringComparison.OrdinalIgnoreCase)
                      || string.Equals(a, SignFlag, StringComparison.OrdinalIgnoreCase));

    /// <summary>The release public key built into this binary.</summary>
    public static MLDsaPublicKeyParameters BuiltInPublicKey()
    {
        using var stream = typeof(ReleaseSignatureCommand).Assembly.GetManifestResourceStream(PublicKeyResource)
            ?? throw new InvalidOperationException("This binary carries no release public key.");
        using var reader = new StreamReader(stream);
        return new PemReader(reader).ReadObject() as MLDsaPublicKeyParameters
            ?? throw new InvalidOperationException("The built-in release public key is not an ML-DSA key.");
    }

    /// <summary>The SHA-256 of a public key's DER SubjectPublicKeyInfo, in lowercase hex.</summary>
    /// <param name="publicKey">The key.</param>
    public static string Fingerprint(AsymmetricKeyParameter publicKey)
        => Convert.ToHexStringLower(SHA256.HashData(ModularCA.Shared.Signing.KeyCodec.SubjectPublicKeyInfoOf(publicKey).GetDerEncoded()));

    /// <summary>Whether <paramref name="signature"/> is the key's ML-DSA signature over <paramref name="message"/>; never throws for a bad one.</summary>
    /// <param name="publicKey">The verifying key.</param>
    /// <param name="message">The signed bytes.</param>
    /// <param name="signature">The signature.</param>
    public static bool Verify(MLDsaPublicKeyParameters publicKey, byte[] message, byte[] signature)
    {
        try
        {
            var verifier = new MLDsaSigner(publicKey.Parameters, deterministic: false);
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>Signs <paramref name="message"/> with the private key in <paramref name="pkcs8Pem"/>.</summary>
    /// <param name="pkcs8Pem">An unencrypted PKCS#8 PEM ML-DSA private key.</param>
    /// <param name="message">The bytes to sign.</param>
    public static byte[] Sign(string pkcs8Pem, byte[] message)
    {
        using var reader = new StringReader(pkcs8Pem);
        var privateKey = new PemReader(reader).ReadObject() as MLDsaPrivateKeyParameters
            ?? throw new InvalidOperationException("The key is not an unencrypted PKCS#8 PEM ML-DSA private key.");
        var signer = new MLDsaSigner(privateKey.Parameters, deterministic: false);
        signer.Init(true, privateKey);
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// Runs the command the line names and returns the exit code: 0 when the signature (and every
    /// named file's hash) holds or the file was signed, 1 otherwise, the reason on one line.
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
        string? signaturePath = null;
        var named = rest.FindIndex(a => string.Equals(a, SignatureFlag, StringComparison.OrdinalIgnoreCase));
        if (named >= 0)
        {
            if (named + 1 >= rest.Count)
            {
                error.WriteLine($"{SignatureFlag} needs a file.");
                return 1;
            }
            signaturePath = rest[named + 1];
            rest.RemoveRange(named, 2);
        }
        var keyed = rest.FindIndex(a => string.Equals(a, PublicKeyFlag, StringComparison.OrdinalIgnoreCase));
        if (keyed >= 0)
        {
            if (keyed + 1 >= rest.Count)
            {
                error.WriteLine($"{PublicKeyFlag} needs a file.");
                return 1;
            }
            try
            {
                using var reader = new StreamReader(rest[keyed + 1]);
                publicKey = new PemReader(reader).ReadObject() as MLDsaPublicKeyParameters
                    ?? throw new InvalidOperationException($"{rest[keyed + 1]} is not a PEM ML-DSA public key.");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                error.WriteLine($"not verified: {ex.Message}");
                return 1;
            }
            rest.RemoveRange(keyed, 2);
        }
        if (rest.Count == 0 || rest[0].StartsWith("--", StringComparison.Ordinal))
        {
            error.WriteLine($"Usage: {VerifyFlag} <SHA256SUMS> [{SignatureFlag} <file>] [{PublicKeyFlag} <pem>] [<released file>...]   or   {SignFlag} <SHA256SUMS> [{SignatureFlag} <file>]");
            return 1;
        }
        var sumsPath = rest[0];
        signaturePath ??= sumsPath + ".sig";

        try
        {
            publicKey ??= BuiltInPublicKey();
            var sums = File.ReadAllBytes(sumsPath);
            if (signing)
            {
                var pem = Environment.GetEnvironmentVariable(KeyVariable);
                if (string.IsNullOrWhiteSpace(pem))
                {
                    error.WriteLine($"{KeyVariable} is not set, so nothing was signed.");
                    return 1;
                }
                var signature = Sign(pem, sums);
                if (!Verify(publicKey, sums, signature))
                {
                    error.WriteLine($"The key in {KeyVariable} is not the release key this build verifies with ({Fingerprint(publicKey)}), so nothing was written.");
                    return 1;
                }
                File.WriteAllBytes(signaturePath, signature);
                output.WriteLine($"signed: {sumsPath} -> {signaturePath} ({signature.Length} bytes), key {Fingerprint(publicKey)}.");
                return 0;
            }

            if (!File.Exists(signaturePath))
            {
                error.WriteLine($"not verified: the signature file {signaturePath} does not exist.");
                return 1;
            }
            if (!Verify(publicKey, sums, File.ReadAllBytes(signaturePath)))
            {
                error.WriteLine($"NOT VERIFIED: {signaturePath} is not the release key's signature over {sumsPath}. Do not install these files.");
                return 1;
            }
            output.WriteLine(keyed >= 0
                ? $"verified: {sumsPath} is signed by the key given with {PublicKeyFlag}, {Fingerprint(publicKey)}. It is not checked against the built-in release key."
                : $"verified: {sumsPath} is signed by the ModularCA release key {Fingerprint(publicKey)}.");

            var listed = System.Text.Encoding.UTF8.GetString(sums)
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(line => line.Split(' ', 2, StringSplitOptions.TrimEntries))
                .Where(parts => parts.Length == 2)
                .ToDictionary(parts => parts[1].TrimStart('*'), parts => parts[0], StringComparer.Ordinal);
            foreach (var file in rest.Skip(1))
            {
                var name = Path.GetFileName(file);
                if (!listed.TryGetValue(name, out var expected))
                {
                    error.WriteLine($"NOT VERIFIED: {name} is not listed in {sumsPath}.");
                    return 1;
                }
                using var stream = File.OpenRead(file);
                var actual = Convert.ToHexStringLower(SHA256.HashData(stream));
                if (!string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                {
                    error.WriteLine($"NOT VERIFIED: {name} has SHA-256 {actual}, and the signed list says {expected}. Do not install it.");
                    return 1;
                }
                output.WriteLine($"verified: {name} matches the signed list.");
            }
            return 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or FormatException or ArgumentException)
        {
            error.WriteLine($"{(signing ? "not signed" : "not verified")}: {ex.Message}");
            return 1;
        }
    }
}
