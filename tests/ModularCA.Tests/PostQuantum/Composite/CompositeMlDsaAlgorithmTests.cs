using System.Text;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Iana;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// The algorithm table of RFC 10073 as the product holds it, against the copy the tests pin
/// (roadmap item Q3.1): names, object identifiers, labels, the prefix and each algorithm's
/// components. The object identifiers are also compared with BouncyCastle's constants.
/// </summary>
public sealed class CompositeMlDsaAlgorithmTests
{
    [Fact]
    public void The_table_holds_the_eighteen_algorithms_of_the_document_in_order()
    {
        Assert.Equal(18, CompositePinned.Rows.Length);
        Assert.Equal(CompositePinned.Rows.Length, CompositeMlDsaAlgorithm.All.Count);

        for (int i = 0; i < CompositePinned.Rows.Length; i++)
        {
            PinnedCompositeAlgorithm pinned = CompositePinned.Rows[i];
            CompositeMlDsaAlgorithm actual = CompositeMlDsaAlgorithm.All[i];

            Assert.Equal(pinned.Name, actual.Name);
            Assert.Equal(pinned.Oid, actual.Oid);
            Assert.Equal(pinned.Label, actual.Label);
            Assert.Equal(pinned.PreHash, PreHashName(actual.PreHash));
            Assert.Equal(pinned.MlDsa, MlDsaNumber(actual.MlDsaParameterSet));
            Assert.Equal(pinned.Traditional, TraditionalName(actual.TraditionalKind));
            Assert.Equal(pinned.RsaBits, actual.RsaModulusBits);
            Assert.Equal(pinned.TraditionalHash, HashName(actual.TraditionalHash));
            Assert.Equal(pinned.PssSalt, actual.PssSaltLength);
            Assert.Equal(pinned.Curve, CurveName(actual.Curve));
            Assert.Equal(pinned.MlDsaPublicKeyLength, actual.MlDsaPublicKeyLength);
            Assert.Equal(pinned.MlDsaSignatureLength, actual.MlDsaSignatureLength);
        }
    }

    [Fact]
    public void The_object_identifiers_run_from_37_to_54_under_the_algorithms_arc()
    {
        for (int i = 0; i < CompositeMlDsaAlgorithm.All.Count; i++)
            Assert.Equal("1.3.6.1.5.5.7.6." + (37 + i), CompositeMlDsaAlgorithm.All[i].Oid);
    }

    [Fact]
    public void The_prefix_is_the_thirty_two_bytes_of_the_document()
    {
        byte[] prefix = CompositeMlDsaAlgorithm.GetPrefixBytes();

        Assert.Equal(32, prefix.Length);
        Assert.Equal(CompositePinned.PrefixHex, Convert.ToHexString(prefix));
        Assert.Equal("CompositeAlgorithmSignatures2025", CompositeMlDsaAlgorithm.Prefix);
    }

    [Fact]
    public void The_object_identifiers_equal_the_constants_of_BouncyCastle()
    {
        var library = new (string Name, DerObjectIdentifier Oid)[]
        {
            ("id-MLDSA44-RSA2048-PSS-SHA256", IanaObjectIdentifiers.id_MLDSA44_RSA2048_PSS_SHA256),
            ("id-MLDSA44-RSA2048-PKCS15-SHA256", IanaObjectIdentifiers.id_MLDSA44_RSA2048_PKCS15_SHA256),
            ("id-MLDSA44-Ed25519-SHA512", IanaObjectIdentifiers.id_MLDSA44_Ed25519_SHA512),
            ("id-MLDSA44-ECDSA-P256-SHA256", IanaObjectIdentifiers.id_MLDSA44_ECDSA_P256_SHA256),
            ("id-MLDSA65-RSA3072-PSS-SHA512", IanaObjectIdentifiers.id_MLDSA65_RSA3072_PSS_SHA512),
            ("id-MLDSA65-RSA3072-PKCS15-SHA512", IanaObjectIdentifiers.id_MLDSA65_RSA3072_PKCS15_SHA512),
            ("id-MLDSA65-RSA4096-PSS-SHA512", IanaObjectIdentifiers.id_MLDSA65_RSA4096_PSS_SHA512),
            ("id-MLDSA65-RSA4096-PKCS15-SHA512", IanaObjectIdentifiers.id_MLDSA65_RSA4096_PKCS15_SHA512),
            ("id-MLDSA65-ECDSA-P256-SHA512", IanaObjectIdentifiers.id_MLDSA65_ECDSA_P256_SHA512),
            ("id-MLDSA65-ECDSA-P384-SHA512", IanaObjectIdentifiers.id_MLDSA65_ECDSA_P384_SHA512),
            ("id-MLDSA65-ECDSA-brainpoolP256r1-SHA512", IanaObjectIdentifiers.id_MLDSA65_ECDSA_brainpoolP256r1_SHA512),
            ("id-MLDSA65-Ed25519-SHA512", IanaObjectIdentifiers.id_MLDSA65_Ed25519_SHA512),
            ("id-MLDSA87-ECDSA-P384-SHA512", IanaObjectIdentifiers.id_MLDSA87_ECDSA_P384_SHA512),
            ("id-MLDSA87-ECDSA-brainpoolP384r1-SHA512", IanaObjectIdentifiers.id_MLDSA87_ECDSA_brainpoolP384r1_SHA512),
            ("id-MLDSA87-Ed448-SHAKE256", IanaObjectIdentifiers.id_MLDSA87_Ed448_SHAKE256),
            ("id-MLDSA87-RSA3072-PSS-SHA512", IanaObjectIdentifiers.id_MLDSA87_RSA3072_PSS_SHA512),
            ("id-MLDSA87-RSA4096-PSS-SHA512", IanaObjectIdentifiers.id_MLDSA87_RSA4096_PSS_SHA512),
            ("id-MLDSA87-ECDSA-P521-SHA512", IanaObjectIdentifiers.id_MLDSA87_ECDSA_P521_SHA512),
        };

        Assert.Equal(CompositePinned.Rows.Length, library.Length);
        foreach ((string name, DerObjectIdentifier oid) in library)
        {
            Assert.Equal(CompositePinned.Row(name).Oid, oid.Id);
            Assert.Equal(oid.Id, CompositeMlDsaAlgorithm.FindByName(name)!.Oid);
        }
    }

    [Fact]
    public void Names_object_identifiers_and_labels_are_unique_and_labels_fit_an_ML_DSA_context()
    {
        Assert.Equal(18, CompositeMlDsaAlgorithm.All.Select(a => a.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Equal(18, CompositeMlDsaAlgorithm.All.Select(a => a.Oid).Distinct().Count());
        Assert.Equal(18, CompositeMlDsaAlgorithm.All.Select(a => a.Label).Distinct().Count());

        foreach (CompositeMlDsaAlgorithm algorithm in CompositeMlDsaAlgorithm.All)
        {
            byte[] label = algorithm.GetLabelBytes();
            Assert.Equal(algorithm.Label, Encoding.ASCII.GetString(label));
            Assert.All(label, b => Assert.InRange(b, (byte)0x21, (byte)0x7E));
            Assert.InRange(label.Length, 1, 255);
        }
    }

    [Theory]
    [MemberData(nameof(CompositePinned.AllNames), MemberType = typeof(CompositePinned))]
    public void An_algorithm_is_found_by_name_in_any_letter_case_and_by_object_identifier(string name)
    {
        PinnedCompositeAlgorithm pinned = CompositePinned.Row(name);

        CompositeMlDsaAlgorithm? byName = CompositeMlDsaAlgorithm.FindByName(name);
        Assert.NotNull(byName);
        Assert.Same(byName, CompositeMlDsaAlgorithm.FindByName(name.ToUpperInvariant()));
        Assert.Same(byName, CompositeMlDsaAlgorithm.FindByName(name.ToLowerInvariant()));
        Assert.Same(byName, CompositeMlDsaAlgorithm.FindByOid(pinned.Oid));
        Assert.Equal(name, byName.ToString());
    }

    [Fact]
    public void An_unknown_name_or_object_identifier_finds_nothing()
    {
        Assert.Null(CompositeMlDsaAlgorithm.FindByName("id-MLDSA65-ECDSA-P384"));
        Assert.Null(CompositeMlDsaAlgorithm.FindByName(""));
        Assert.Null(CompositeMlDsaAlgorithm.FindByOid("1.3.6.1.5.5.7.6.36"));
        Assert.Null(CompositeMlDsaAlgorithm.FindByOid("1.3.6.1.5.5.7.6.55"));
        Assert.Null(CompositeMlDsaAlgorithm.FindByOid("2.16.840.1.101.3.4.3.18"));
    }

    [Fact]
    public void Every_algorithm_is_supported_with_BouncyCastle_2_7_0()
    {
        foreach (CompositeMlDsaAlgorithm algorithm in CompositeMlDsaAlgorithm.All)
        {
            Assert.True(algorithm.IsSupported, algorithm.Name);
            Assert.Null(algorithm.UnsupportedReason);
        }
    }

    [Fact]
    public void The_pre_hash_lengths_are_32_bytes_for_SHA_256_and_64_bytes_otherwise()
    {
        foreach (CompositeMlDsaAlgorithm algorithm in CompositeMlDsaAlgorithm.All)
            Assert.Equal(algorithm.PreHash == CompositePreHash.Sha256 ? 32 : 64, algorithm.PreHashLength);
    }

    private static string PreHashName(CompositePreHash preHash) => preHash switch
    {
        CompositePreHash.Sha256 => "SHA256",
        CompositePreHash.Sha512 => "SHA512",
        CompositePreHash.Shake256 => "SHAKE256",
        _ => throw new InvalidOperationException(),
    };

    private static int MlDsaNumber(CompositeMlDsaParameterSet parameterSet) => parameterSet switch
    {
        CompositeMlDsaParameterSet.MlDsa44 => 44,
        CompositeMlDsaParameterSet.MlDsa65 => 65,
        CompositeMlDsaParameterSet.MlDsa87 => 87,
        _ => throw new InvalidOperationException(),
    };

    private static string TraditionalName(CompositeTraditionalKind kind) => kind switch
    {
        CompositeTraditionalKind.RsaPss => "RSA-PSS",
        CompositeTraditionalKind.RsaPkcs1 => "RSA-PKCS15",
        CompositeTraditionalKind.Ecdsa => "ECDSA",
        CompositeTraditionalKind.Ed25519 => "Ed25519",
        CompositeTraditionalKind.Ed448 => "Ed448",
        _ => throw new InvalidOperationException(),
    };

    private static string HashName(CompositeTraditionalHash hash) => hash switch
    {
        CompositeTraditionalHash.None => "",
        CompositeTraditionalHash.Sha256 => "SHA256",
        CompositeTraditionalHash.Sha384 => "SHA384",
        CompositeTraditionalHash.Sha512 => "SHA512",
        _ => throw new InvalidOperationException(),
    };

    private static string CurveName(CompositeCurve curve) => curve switch
    {
        CompositeCurve.None => "",
        CompositeCurve.Secp256r1 => "secp256r1",
        CompositeCurve.Secp384r1 => "secp384r1",
        CompositeCurve.Secp521r1 => "secp521r1",
        CompositeCurve.BrainpoolP256r1 => "brainpoolP256r1",
        CompositeCurve.BrainpoolP384r1 => "brainpoolP384r1",
        _ => throw new InvalidOperationException(),
    };
}
