using System.Diagnostics.CodeAnalysis;
using System.Reflection;
using System.Security.Cryptography;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

// The SubjectPublicKeyInfo and PKCS#8 members of MLKem are experimental in .NET 10 (the rest is
// not; see the first test). Only these tests use them, as a second implementation to compare with.
#pragma warning disable SYSLIB5006

/// <summary>
/// The product's ML-KEM against the .NET runtime's <see cref="MLKem"/>, an implementation written
/// independently of BouncyCastle: each reads the other's keys, and a secret one encapsulates the
/// other decapsulates. Skipped, with the reason, on a platform where the runtime has no ML-KEM.
/// </summary>
public sealed class MlKemDotNetCrossCheckTests
{
    public static TheoryData<string> Names() => [.. MlKem.Names];

    private static MLKemAlgorithm DotNet(string name) => name switch
    {
        "ML-KEM-512" => MLKemAlgorithm.MLKem512,
        "ML-KEM-768" => MLKemAlgorithm.MLKem768,
        _ => MLKemAlgorithm.MLKem1024,
    };

    /// <summary>
    /// Which members of the runtime's ML-KEM are marked experimental (SYSLIB5006) in .NET 10: the
    /// type and the raw-key members (generate, the seed, the encapsulation and decapsulation keys,
    /// encapsulate, decapsulate) are not; the SubjectPublicKeyInfo, PKCS#8 and PEM members are.
    /// The product depends on none of them. Runs on every platform.
    /// </summary>
    [Fact]
    public void Only_the_encoded_key_members_of_the_runtime_s_ml_kem_are_experimental()
    {
        static bool Experimental(MemberInfo m) => m.GetCustomAttributes(typeof(ExperimentalAttribute), inherit: false).Length > 0;
        var members = typeof(MLKem).GetMembers(BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly);

        Assert.False(Experimental(typeof(MLKem)));
        Assert.False(Experimental(typeof(MLKemAlgorithm)));
        foreach (var core in new[] { "GenerateKey", "ImportPrivateSeed", "ImportEncapsulationKey", "ImportDecapsulationKey",
                     "Encapsulate", "Decapsulate", "ExportEncapsulationKey", "ExportDecapsulationKey", "ExportPrivateSeed", "IsSupported" })
            Assert.All(members.Where(m => m.Name == core), m => Assert.False(Experimental(m), $"{m.Name} is marked experimental"));
        foreach (var encoded in new[] { "ImportSubjectPublicKeyInfo", "ImportPkcs8PrivateKey", "ExportSubjectPublicKeyInfo", "ExportPkcs8PrivateKey" })
            Assert.All(members.Where(m => m.Name == encoded), m => Assert.True(Experimental(m), $"{m.Name} is no longer marked experimental"));
    }

    /// <summary>The same 64-byte seed gives the same encapsulation and decapsulation keys in both.</summary>
    [RuntimeMlKemTheory]
    [MemberData(nameof(Names))]
    public void The_same_seed_gives_the_same_keys(string name)
    {
        var seed = RandomNumberGenerator.GetBytes(MlKem.SeedLength);
        var ours = MlKem.FromSeed(name, seed);

        using var theirs = MLKem.ImportPrivateSeed(DotNet(name), seed);

        Assert.Equal(theirs.ExportEncapsulationKey(), ours.GetPublicKeyEncoded());
        Assert.Equal(theirs.ExportDecapsulationKey(), ours.GetEncoded());
        Assert.Equal(theirs.ExportSubjectPublicKeyInfo(), KeyCodec.SubjectPublicKeyInfoOf(ours.GetPublicKey()).GetEncoded(Asn1Encodable.Der));
    }

    /// <summary>
    /// The product encapsulates to a key it generated; BouncyCastle and the runtime, given the
    /// private key in each PKCS#8 form the product writes, both decapsulate to the same secret.
    /// </summary>
    [RuntimeMlKemTheory]
    [MemberData(nameof(Names))]
    public void A_secret_the_product_encapsulates_both_decapsulate(string name)
    {
        var pair = MlKem.GenerateKeyPair(name);
        var privateKey = (MLKemPrivateKeyParameters)pair.Private;
        var (ciphertext, secret) = MlKem.Encapsulate((MLKemPublicKeyParameters)pair.Public);

        Assert.Equal(secret, MlKem.Decapsulate(privateKey, ciphertext));
        foreach (var format in new[] { MLKemPrivateKeyParameters.Format.SeedOnly, MLKemPrivateKeyParameters.Format.EncodingOnly, MLKemPrivateKeyParameters.Format.SeedAndEncoding })
        {
            var key = format == MLKemPrivateKeyParameters.Format.EncodingOnly
                ? MLKemPrivateKeyParameters.FromEncoding(privateKey.Parameters, privateKey.GetEncoded())
                : privateKey.WithPreferredFormat(format);
            using var theirs = MLKem.ImportPkcs8PrivateKey(KeyCodec.PrivateKeyInfoOf(key).GetEncoded(Asn1Encodable.Der));
            Assert.Equal(secret, theirs.Decapsulate(ciphertext));
        }
    }

    /// <summary>The runtime encapsulates to the product's public key, read from its SubjectPublicKeyInfo; the product decapsulates.</summary>
    [RuntimeMlKemTheory]
    [MemberData(nameof(Names))]
    public void A_secret_the_runtime_encapsulates_to_the_product_s_key_the_product_decapsulates(string name)
    {
        var pair = MlKem.GenerateKeyPair(name);
        using var theirs = MLKem.ImportSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(pair.Public).GetEncoded(Asn1Encodable.Der));

        theirs.Encapsulate(out var ciphertext, out var secret);

        Assert.Equal(secret, MlKem.Decapsulate((MLKemPrivateKeyParameters)pair.Private, ciphertext));
    }

    /// <summary>A key the runtime generates and exports as PKCS#8 and SubjectPublicKeyInfo reads through the product's codec.</summary>
    [RuntimeMlKemTheory]
    [MemberData(nameof(Names))]
    public void A_key_the_runtime_generates_reads_through_the_product_s_codec(string name)
    {
        using var theirs = MLKem.GenerateKey(DotNet(name));
        var privateKey = Assert.IsType<MLKemPrivateKeyParameters>(KeyCodec.PrivateKey(theirs.ExportPkcs8PrivateKey()));
        var publicKey = Assert.IsType<MLKemPublicKeyParameters>(KeyCodec.PublicKey(theirs.ExportSubjectPublicKeyInfo()));

        Assert.Equal(name, MlKem.NameOf(privateKey));
        Assert.Equal(theirs.ExportEncapsulationKey(), publicKey.GetEncoded());
        var (ciphertext, secret) = MlKem.Encapsulate(publicKey);
        Assert.Equal(secret, theirs.Decapsulate(ciphertext));
        Assert.Equal(secret, MlKem.Decapsulate(privateKey, ciphertext));
    }

    /// <summary>The ACVP decapsulation cases agree with the runtime too, modified ciphertexts included.</summary>
    [RuntimeMlKemFact]
    public void The_runtime_agrees_with_the_acvp_decapsulation_cases()
    {
        foreach (var vector in AcvpMlKemFile.Of("decapsulation"))
        {
            using var theirs = MLKem.ImportDecapsulationKey(DotNet(vector.ParameterSet), vector["dk"]);
            Assert.Equal(vector["k"], theirs.Decapsulate(vector["c"]));
        }
    }
}

/// <summary>A theory that runs only where the .NET runtime has ML-KEM (<see cref="MLKem.IsSupported"/>).</summary>
public sealed class RuntimeMlKemTheoryAttribute : TheoryAttribute
{
    /// <summary>Skips the theory when the runtime has no ML-KEM on this platform.</summary>
    public RuntimeMlKemTheoryAttribute()
    {
        if (!MLKem.IsSupported)
            Skip = "The .NET runtime has no ML-KEM on this platform (MLKem.IsSupported is false).";
    }
}

/// <summary>A fact that runs only where the .NET runtime has ML-KEM (<see cref="MLKem.IsSupported"/>).</summary>
public sealed class RuntimeMlKemFactAttribute : FactAttribute
{
    /// <summary>Skips the fact when the runtime has no ML-KEM on this platform.</summary>
    public RuntimeMlKemFactAttribute()
    {
        if (!MLKem.IsSupported)
            Skip = "The .NET runtime has no ML-KEM on this platform (MLKem.IsSupported is false).";
    }
}

#pragma warning restore SYSLIB5006
