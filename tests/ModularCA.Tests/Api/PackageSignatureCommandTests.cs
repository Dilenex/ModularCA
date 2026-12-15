using System.Reflection;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Roles;
using ModularCA.Tests.Updates;
using Org.BouncyCastle.OpenSsl;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>--sign-package</c> and <c>--verify-package</c> (<c>PackageSignatureCommand</c>, loaded from
/// the built API by reflection): a package signed with a key verifies under that key and prints
/// what the host helper reads; the built-in key refuses it; an unsigned file and a refused package
/// exit with their own codes; a package is signed once; and the private key must be the one the
/// command verifies with.
/// </summary>
[Collection(ModularCA.Tests.TestUtils.EnvVarsCollection.Name)]
public sealed class PackageSignatureCommandTests : IDisposable
{
    private static Type Command => ApiAssembly.TypeNamed("ModularCA.API.Startup.PackageSignatureCommand");

    private readonly string _dir = Directory.CreateTempSubdirectory("mca-pkgcmd-").FullName;
    private readonly string _privatePem;
    private readonly string _publicPath;
    private readonly string _archive;

    public PackageSignatureCommandTests()
    {
        var (privateKey, publicKey) = SignedPackageTests.NewKey();
        _privatePem = Pem(privateKey);
        _publicPath = Path.Combine(_dir, "key.pub.pem");
        File.WriteAllText(_publicPath, Pem(publicKey));
        _archive = Path.Combine(_dir, "modularca-9.9.9-linux-x64.tar.gz");
        SignedPackageTests.WriteTarGz(_archive);
    }

    /// <summary>Removes the working directory.</summary>
    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    [Fact]
    public void A_signed_package_verifies_and_prints_what_the_helper_reads()
    {
        var (signed, signOutput) = Run(_privatePem, "--sign-package", _archive, "--version", "9.9.9", "--public-key", _publicPath);
        Assert.True(signed == 0, signOutput);

        var (code, output) = Run(null, "--verify-package", _archive, "--public-key", _publicPath);

        Assert.True(code == 0, output);
        Assert.Contains("\nversion=9.9.9", output.ReplaceLineEndings("\n"));
        Assert.Contains("\nplatform=linux-x64", output.ReplaceLineEndings("\n"));
        Assert.Matches("sha256=[0-9a-f]{64}", output);
        Assert.Contains("not checked against the built-in release key", output);
    }

    [Fact]
    public void Signing_to_another_file_leaves_the_archive_unsigned()
    {
        var output = Path.Combine(_dir, "signed.tar.gz");

        Assert.Equal(0, Run(_privatePem, "--sign-package", _archive, "--version", "9.9.9", "--out", output, "--public-key", _publicPath).Code);

        Assert.Equal(0, Run(null, "--verify-package", output, "--public-key", _publicPath).Code);
        Assert.Equal(2, Run(null, "--verify-package", _archive, "--public-key", _publicPath).Code);
    }

    [Fact]
    public void The_built_in_key_refuses_a_package_signed_with_another_key()
    {
        Assert.Equal(0, Run(_privatePem, "--sign-package", _archive, "--version", "9.9.9", "--public-key", _publicPath).Code);

        var (code, output) = Run(null, "--verify-package", _archive);

        Assert.Equal(3, code);
        Assert.Contains($"NOT VERIFIED ({SignedPackage.Codes.WrongKey})", output);
    }

    [Fact]
    public void An_unsigned_file_exits_2_and_a_changed_package_exits_3()
    {
        Assert.Equal(2, Run(null, "--verify-package", _archive).Code);

        Assert.Equal(0, Run(_privatePem, "--sign-package", _archive, "--version", "9.9.9", "--public-key", _publicPath).Code);
        using (var stream = new FileStream(_archive, FileMode.Open, FileAccess.ReadWrite))
        {
            stream.Seek(30, SeekOrigin.Begin);
            stream.WriteByte(0);
            stream.WriteByte(0);
        }
        var (code, output) = Run(null, "--verify-package", _archive, "--public-key", _publicPath);
        Assert.Equal(3, code);
        Assert.Contains(SignedPackage.Codes.HashMismatch, output);
    }

    [Fact]
    public void A_package_is_signed_once_and_only_with_the_verifying_key()
    {
        var (code, output) = Run(_privatePem, "--sign-package", _archive, "--version", "9.9.9");
        Assert.Equal(1, code);
        Assert.Contains("is not the release key this build verifies with", output);
        Assert.Equal(2, Run(null, "--verify-package", _archive, "--public-key", _publicPath).Code);

        Assert.Equal(0, Run(_privatePem, "--sign-package", _archive, "--version", "9.9.9", "--public-key", _publicPath).Code);
        (code, output) = Run(_privatePem, "--sign-package", _archive, "--version", "9.9.9", "--public-key", _publicPath);
        Assert.Equal(1, code);
        Assert.Contains("already carries a package trailer", output);
    }

    [Fact]
    public void Without_a_key_a_version_or_a_file_nothing_is_signed()
    {
        Assert.Contains("MODULARCA_RELEASE_KEY is not set", Run(null, "--sign-package", _archive, "--version", "9.9.9", "--public-key", _publicPath).Output);
        Assert.Equal(1, Run(_privatePem, "--sign-package", _archive, "--public-key", _publicPath).Code);
        Assert.Equal(1, Run(null, "--verify-package").Code);
        Assert.Equal(1, Run(null, "--verify-package", _archive, "--version", "1.0.0").Code);
        Assert.Equal(1, Run(_privatePem, "--sign-package", _archive, "--version", "bad\nversion", "--public-key", _publicPath).Code);
        Assert.Equal(2, Run(null, "--verify-package", _archive, "--public-key", _publicPath).Code);
    }

    [Fact]
    public void The_flags_are_dispatched_before_any_configuration_is_read()
    {
        var program = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.API", "StartModularCA.cs"));
        var dispatch = program.IndexOf("PackageSignatureCommand.IsNamedIn(args)", StringComparison.Ordinal);

        Assert.True(dispatch > program.IndexOf("ReleaseSignatureCommand.IsNamedIn(args)", StringComparison.Ordinal));
        Assert.True(dispatch < program.IndexOf("// --check-ready:", StringComparison.Ordinal));
        Assert.True(dispatch < program.IndexOf("WebApplication.CreateBuilder", StringComparison.Ordinal));
        Assert.True((bool)Command.GetMethod("IsNamedIn")!.Invoke(null, [new[] { "--verify-package", "x" }])!);
        Assert.False((bool)Command.GetMethod("IsNamedIn")!.Invoke(null, [new[] { "--verify-release", "x" }])!);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("The repository root was not found.");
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
