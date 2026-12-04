using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Signing.Composite;
using Xunit;
using DotNetAlgorithm = System.Security.Cryptography.CompositeMLDsaAlgorithm;

namespace ModularCA.Tests.PostQuantum.Composite;

// CompositeMLDsa is an experimental API of .NET 10. Only these tests use it, as a second
// implementation to compare with; no product code depends on it.
#pragma warning disable SYSLIB5006

/// <summary>
/// The library against the composite ML-DSA of the .NET runtime
/// (<see cref="CompositeMLDsa"/>), an implementation written independently of this one: each
/// verifies the other's signatures and reads the other's keys. The runtime implements only some
/// of the algorithms, and none on a platform without ML-DSA; the theories cover what it has and
/// are reported as skipped when it has nothing. Agreement here shows that two implementations
/// read the construction the same way; it does not replace the test vectors of RFC 10073.
/// </summary>
public sealed class CompositeMlDsaDotNetCrossCheckTests
{
    private static readonly byte[] Message = Encoding.ASCII.GetBytes("A message for the cross-check with the runtime.");
    private static readonly byte[] Context = Encoding.ASCII.GetBytes("example context");
    private static readonly byte[] OtherContext = Encoding.ASCII.GetBytes("another context");

    private static readonly DotNetAlgorithm[] DotNetAlgorithms =
    {
        DotNetAlgorithm.MLDsa44WithRSA2048Pss,
        DotNetAlgorithm.MLDsa44WithRSA2048Pkcs15,
        DotNetAlgorithm.MLDsa44WithEd25519,
        DotNetAlgorithm.MLDsa44WithECDsaP256,
        DotNetAlgorithm.MLDsa65WithRSA3072Pss,
        DotNetAlgorithm.MLDsa65WithRSA3072Pkcs15,
        DotNetAlgorithm.MLDsa65WithRSA4096Pss,
        DotNetAlgorithm.MLDsa65WithRSA4096Pkcs15,
        DotNetAlgorithm.MLDsa65WithECDsaP256,
        DotNetAlgorithm.MLDsa65WithECDsaP384,
        DotNetAlgorithm.MLDsa65WithECDsaBrainpoolP256r1,
        DotNetAlgorithm.MLDsa65WithEd25519,
        DotNetAlgorithm.MLDsa87WithECDsaP384,
        DotNetAlgorithm.MLDsa87WithECDsaBrainpoolP384r1,
        DotNetAlgorithm.MLDsa87WithEd448,
        DotNetAlgorithm.MLDsa87WithRSA3072Pss,
        DotNetAlgorithm.MLDsa87WithRSA4096Pss,
        DotNetAlgorithm.MLDsa87WithECDsaP521,
    };

    /// <summary>The names of the algorithms the runtime implements on this platform, as theory data.</summary>
    public static IEnumerable<object[]> NamesTheRuntimeImplements =>
        DotNetAlgorithms.Where(CompositeMLDsa.IsAlgorithmSupported).Select(algorithm => new object[] { "id-" + algorithm.Name });

    [Fact]
    public void The_runtime_names_the_same_eighteen_algorithms()
    {
        Assert.Equal(
            CompositePinned.Rows.Select(row => row.Name),
            DotNetAlgorithms.Select(algorithm => "id-" + algorithm.Name));
    }

    [RuntimeCompositeTheory]
    [MemberData(nameof(NamesTheRuntimeImplements))]
    public void The_runtime_verifies_our_signatures_and_we_verify_its_signatures(string name)
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        DotNetAlgorithm dotNetAlgorithm = DotNetAlgorithms.Single(algorithm => "id-" + algorithm.Name == name);

        using CompositeMLDsa theirPublicKey = CompositeMLDsa.ImportCompositeMLDsaPublicKey(dotNetAlgorithm, key.PublicKey.GetEncoded());
        byte[] oursWithContext = CompositeMlDsaSigner.Sign(key, Message, Context);
        byte[] oursWithoutContext = CompositeMlDsaSigner.Sign(key, Message, null);
        Assert.True(theirPublicKey.VerifyData(Message, oursWithContext, Context));
        Assert.True(theirPublicKey.VerifyData(Message, oursWithoutContext, null));
        Assert.False(theirPublicKey.VerifyData(Message, oursWithContext, OtherContext));
        Assert.False(theirPublicKey.VerifyData(Message, oursWithContext, null));

        using CompositeMLDsa theirPrivateKey = CompositeMLDsa.ImportCompositeMLDsaPrivateKey(dotNetAlgorithm, key.GetEncoded());
        byte[] theirsWithContext = theirPrivateKey.SignData(Message, Context);
        byte[] theirsWithoutContext = theirPrivateKey.SignData(Message, null);
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, theirsWithContext));
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, null, theirsWithoutContext));
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, OtherContext, theirsWithContext));
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, null, theirsWithContext));
    }

    [RuntimeCompositeTheory]
    [MemberData(nameof(NamesTheRuntimeImplements))]
    public void The_runtime_and_the_library_write_the_same_key_structures(string name)
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        DotNetAlgorithm dotNetAlgorithm = DotNetAlgorithms.Single(algorithm => "id-" + algorithm.Name == name);
        byte[] publicKey = key.PublicKey.GetEncoded();

        using CompositeMLDsa fromSubjectPublicKeyInfo = CompositeMLDsa.ImportSubjectPublicKeyInfo(key.PublicKey.GetSubjectPublicKeyInfo());
        Assert.Equal(dotNetAlgorithm, fromSubjectPublicKeyInfo.Algorithm);
        Assert.Equal(publicKey, fromSubjectPublicKeyInfo.ExportCompositeMLDsaPublicKey());
        Assert.Equal(key.PublicKey.GetSubjectPublicKeyInfo(), fromSubjectPublicKeyInfo.ExportSubjectPublicKeyInfo());

        using CompositeMLDsa fromPkcs8 = CompositeMLDsa.ImportPkcs8PrivateKey(key.GetPkcs8());
        Assert.Equal(dotNetAlgorithm, fromPkcs8.Algorithm);
        Assert.Equal(publicKey, fromPkcs8.ExportCompositeMLDsaPublicKey());

        // The runtime may write another private exponent for the same RSA key, so the private
        // key is compared through the library's decoder and not byte for byte.
        Assert.True(CompositeMlDsaPrivateKey.TryDecodePkcs8(fromPkcs8.ExportPkcs8PrivateKey(), out CompositeMlDsaPrivateKey? decoded));
        Assert.Same(key.Algorithm, decoded.Algorithm);
        Assert.Equal(publicKey, decoded.PublicKey.GetEncoded());
        Assert.Equal(key.GetEncoded()[..32], decoded.GetEncoded()[..32]);
        if (key.Algorithm.RsaModulusBits == 0)
            Assert.Equal(key.GetPkcs8(), fromPkcs8.ExportPkcs8PrivateKey());
    }

    [RuntimeCompositeTheory]
    [MemberData(nameof(NamesTheRuntimeImplements))]
    public void A_key_the_runtime_generates_is_read_by_the_library(string name)
    {
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.FindByName(name)!;
        DotNetAlgorithm dotNetAlgorithm = DotNetAlgorithms.Single(candidate => "id-" + candidate.Name == name);

        using CompositeMLDsa theirKey = CompositeMLDsa.GenerateKey(dotNetAlgorithm);
        byte[] theirPublicKey = theirKey.ExportCompositeMLDsaPublicKey();

        Assert.True(CompositeMlDsaPrivateKey.TryDecode(algorithm, theirKey.ExportCompositeMLDsaPrivateKey(), out CompositeMlDsaPrivateKey? ourKey));
        Assert.Equal(theirPublicKey, ourKey.PublicKey.GetEncoded());
        Assert.True(CompositeMlDsaPublicKey.TryDecode(algorithm, theirPublicKey, out CompositeMlDsaPublicKey? ourPublicKey));
        Assert.True(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(theirKey.ExportSubjectPublicKeyInfo(), out _));
        Assert.True(CompositeMlDsaPrivateKey.TryDecodePkcs8(theirKey.ExportPkcs8PrivateKey(), out _));

        Assert.True(theirKey.VerifyData(Message, CompositeMlDsaSigner.Sign(ourKey, Message, Context), Context));
        Assert.True(CompositeMlDsaSigner.Verify(ourPublicKey, Message, Context, theirKey.SignData(Message, Context)));
    }
}

/// <summary>
/// A theory that needs the composite ML-DSA of the .NET runtime, reported as skipped on a
/// platform where the runtime implements none of the algorithms.
/// </summary>
public sealed class RuntimeCompositeTheoryAttribute : TheoryAttribute
{
    /// <summary>Skips the theory when the runtime has no composite ML-DSA on this platform.</summary>
    public RuntimeCompositeTheoryAttribute()
    {
        if (!CompositeMLDsa.IsSupported || !CompositeMlDsaDotNetCrossCheckTests.NamesTheRuntimeImplements.Any())
            Skip = "The .NET runtime has no composite ML-DSA on this platform.";
    }
}

#pragma warning restore SYSLIB5006
