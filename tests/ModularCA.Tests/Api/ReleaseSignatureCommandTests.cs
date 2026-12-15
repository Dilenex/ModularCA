using System.Reflection;
using System.Security.Cryptography;
using ModularCA.Tests.Roles;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>--sign-release</c> and <c>--verify-release</c> (<c>ReleaseSignatureCommand</c>, loaded from
/// the built API by reflection): a signature over <c>SHA256SUMS</c> holds only under the key that
/// made it, a changed list or a changed file is refused, and the built-in key is the one the
/// repository publishes.
/// </summary>
[Collection(ModularCA.Tests.TestUtils.EnvVarsCollection.Name)]
public sealed class ReleaseSignatureCommandTests : IDisposable
{
    private static Type Command => ApiAssembly.TypeNamed("ModularCA.API.Startup.ReleaseSignatureCommand");

    private readonly string _dir = Directory.CreateTempSubdirectory("mca-release-").FullName;
    private readonly string _privatePem;
    private readonly string _publicPath;
    private readonly string _sums;
    private readonly string _artifact;

    public ReleaseSignatureCommandTests()
    {
        var generator = new MLDsaKeyPairGenerator();
        generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), MLDsaParameters.ml_dsa_65));
        var pair = generator.GenerateKeyPair();
        _privatePem = Pem(pair.Private);
        _publicPath = Path.Combine(_dir, "key.pub.pem");
        File.WriteAllText(_publicPath, Pem(pair.Public));

        _artifact = Path.Combine(_dir, "modularca-9.9.9-linux-x64.tar.gz");
        File.WriteAllBytes(_artifact, RandomNumberGenerator.GetBytes(4096));
        _sums = Path.Combine(_dir, "SHA256SUMS");
        File.WriteAllText(_sums, $"{Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(_artifact)))}  {Path.GetFileName(_artifact)}\n");
    }

    /// <summary>Removes the working directory.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public void A_signed_list_and_its_file_verify_under_the_key_that_signed()
    {
        var (signed, signOutput) = Run(_privatePem, "--sign-release", _sums, "--public-key", _publicPath);
        Assert.True(signed == 0, signOutput);
        Assert.Equal(3309, new FileInfo(_sums + ".sig").Length);

        var (verified, output) = Run(null, "--verify-release", _sums, "--public-key", _publicPath, _artifact);
        Assert.True(verified == 0, output);
        Assert.Contains("matches the signed list", output);
        Assert.Contains("not checked against the built-in release key", output);
    }

    [Fact]
    public void The_built_in_key_refuses_a_signature_made_with_another_key()
    {
        Assert.Equal(0, Run(_privatePem, "--sign-release", _sums, "--public-key", _publicPath).Code);

        var (code, output) = Run(null, "--verify-release", _sums);
        Assert.Equal(1, code);
        Assert.Contains("NOT VERIFIED", output);
    }

    [Fact]
    public void Signing_with_a_key_other_than_the_built_in_one_writes_nothing()
    {
        var (code, output) = Run(_privatePem, "--sign-release", _sums);
        Assert.Equal(1, code);
        Assert.Contains("is not the release key this build verifies with", output);
        Assert.False(File.Exists(_sums + ".sig"));
    }

    [Fact]
    public void A_changed_list_a_changed_file_and_an_unlisted_file_are_refused()
    {
        Assert.Equal(0, Run(_privatePem, "--sign-release", _sums, "--public-key", _publicPath).Code);

        var unlisted = Path.Combine(_dir, "other.zip");
        File.WriteAllText(unlisted, "x");
        var (code, output) = Run(null, "--verify-release", _sums, "--public-key", _publicPath, unlisted);
        Assert.Equal(1, code);
        Assert.Contains("is not listed", output);

        File.AppendAllText(_artifact, "x");
        (code, output) = Run(null, "--verify-release", _sums, "--public-key", _publicPath, _artifact);
        Assert.Equal(1, code);
        Assert.Contains("Do not install it", output);

        File.AppendAllText(_sums, "\n");
        (code, output) = Run(null, "--verify-release", _sums, "--public-key", _publicPath);
        Assert.Equal(1, code);
        Assert.Contains("NOT VERIFIED", output);
    }

    [Fact]
    public void Without_a_key_or_a_signature_nothing_passes()
    {
        var (code, output) = Run(null, "--sign-release", _sums, "--public-key", _publicPath);
        Assert.Equal(1, code);
        Assert.Contains("MODULARCA_RELEASE_KEY is not set", output);

        (code, output) = Run(null, "--verify-release", _sums);
        Assert.Equal(1, code);
        Assert.Contains("does not exist", output);

        Assert.Equal(1, Run(null, "--verify-release").Code);
    }

    [Fact]
    public void The_built_in_key_is_the_published_one()
    {
        var key = Command.GetMethod("BuiltInPublicKey", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, null)!;
        var fingerprint = (string)Command.GetMethod("Fingerprint", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, [key])!;
        Assert.Equal("265629edf89e602c55fb4e9c5d6cf6d61d0001fb409bec306204323c06079610", fingerprint);
    }

    private static string Pem(object key)
    {
        using var writer = new StringWriter();
        new PemWriter(writer).WriteObject(key);
        return writer.ToString();
    }

    private static (int Code, string Output) Run(string? privateKeyPem, params string[] args)
    {
        const string variable = "MODULARCA_RELEASE_KEY";
        var before = Environment.GetEnvironmentVariable(variable);
        Environment.SetEnvironmentVariable(variable, privateKeyPem);
        try
        {
            using var output = new StringWriter();
            using var error = new StringWriter();
            var code = (int)Command.GetMethod("Run", BindingFlags.Public | BindingFlags.Static)!
                .Invoke(null, [args, output, error, null])!;
            return (code, output.ToString() + error);
        }
        finally
        {
            Environment.SetEnvironmentVariable(variable, before);
        }
    }
}
