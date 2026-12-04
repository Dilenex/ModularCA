using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// Composite ML-DSA keys and signatures on the wire (RFC 10073 §4 and §5, roadmap item Q3.2):
/// the fixed sizes, round trips, the inputs that must be refused, and the exact bytes of the
/// <c>SubjectPublicKeyInfo</c> and PKCS#8 structures.
/// </summary>
public sealed class CompositeMlDsaSerializationTests
{
    private static readonly byte[] Message = Encoding.ASCII.GetBytes("A message for the composite serialization tests.");
    private static readonly byte[] Context = Encoding.ASCII.GetBytes("example context");

    /// <summary>The DER of the object identifier 1.3.6.1.5.5.7.6, without its last arc.</summary>
    private const string CompositeOidDerStart = "06082B06010505070600";

    /// <summary>The names of the algorithms the library supports, as theory data.</summary>
    public static IEnumerable<object[]> SupportedNames => CompositeTestKeys.SupportedNames;

    /// <summary>The algorithms whose key generation is quick: every one except RSA with 3072 or 4096 bits.</summary>
    public static IEnumerable<object[]> QuickToGenerateNames =>
        CompositePinned.Rows.Where(row => row.RsaBits is 0 or 2048).Select(row => new object[] { row.Name });

    /// <summary>The algorithms whose key generation is slow: RSA with 3072 or 4096 bits.</summary>
    public static IEnumerable<object[]> SlowToGenerateNames =>
        CompositePinned.Rows.Where(row => row.RsaBits is 3072 or 4096).Select(row => new object[] { row.Name });

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void Keys_and_signatures_have_the_sizes_the_document_fixes(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);

        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] privateKey = key.GetEncoded();
        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, Context);

        byte[] traditionalPublicKey = publicKey[row.MlDsaPublicKeyLength..];
        byte[] traditionalPrivateKey = privateKey[32..];
        byte[] traditionalSignature = signature[row.MlDsaSignatureLength..];

        switch (row.Traditional)
        {
            case "RSA-PSS":
            case "RSA-PKCS15":
                // RSAPublicKey with a modulus of the full size and the exponent 65537.
                Assert.Equal(row.RsaBits switch { 2048 => 270, 3072 => 398, 4096 => 526, _ => -1 }, traditionalPublicKey.Length);
                Assert.Equal(0x30, traditionalPublicKey[0]);
                Assert.Equal(0x30, traditionalPrivateKey[0]);
                Assert.Equal(row.RsaBits / 8, traditionalSignature.Length);
                break;

            case "ECDSA":
                int fieldLength = FieldLength(row.Curve);
                Assert.Equal(1 + 2 * fieldLength, traditionalPublicKey.Length);
                Assert.Equal(0x04, traditionalPublicKey[0]);
                Assert.Equal(EcPrivateKeyLength(row.Curve), traditionalPrivateKey.Length);
                Assert.Equal(0x30, traditionalSignature[0]);
                Assert.InRange(traditionalSignature.Length, 8, 2 * (fieldLength + 3) + 3);
                break;

            case "Ed25519":
                Assert.Equal(32, traditionalPublicKey.Length);
                Assert.Equal(32, traditionalPrivateKey.Length);
                Assert.Equal(64, traditionalSignature.Length);
                break;

            case "Ed448":
                Assert.Equal(57, traditionalPublicKey.Length);
                Assert.Equal(57, traditionalPrivateKey.Length);
                Assert.Equal(114, traditionalSignature.Length);
                break;

            default:
                throw new InvalidOperationException();
        }

        // The ML-DSA parts are what BouncyCastle produces for the parameter set, at the fixed sizes.
        MLDsaParameters parameters = row.MlDsa switch
        {
            44 => MLDsaParameters.ml_dsa_44,
            65 => MLDsaParameters.ml_dsa_65,
            _ => MLDsaParameters.ml_dsa_87,
        };
        byte[] mlDsaPublicKey = MLDsaPrivateKeyParameters.FromSeed(parameters, privateKey[..32]).GetPublicKeyEncoded();
        Assert.Equal(row.MlDsaPublicKeyLength, mlDsaPublicKey.Length);
        Assert.Equal(mlDsaPublicKey, publicKey[..row.MlDsaPublicKeyLength]);
        Assert.Equal(row.MlDsaSignatureLength + traditionalSignature.Length, signature.Length);
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_public_key_a_private_key_and_a_signature_round_trip(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        CompositeMlDsaAlgorithm algorithm = key.Algorithm;

        byte[] publicKey = key.PublicKey.GetEncoded();
        Assert.True(CompositeMlDsaPublicKey.TryDecode(algorithm, publicKey, out CompositeMlDsaPublicKey? decodedPublicKey));
        Assert.Same(algorithm, decodedPublicKey.Algorithm);
        Assert.Equal(publicKey, decodedPublicKey.GetEncoded());

        byte[] privateKey = key.GetEncoded();
        Assert.True(CompositeMlDsaPrivateKey.TryDecode(algorithm, privateKey, out CompositeMlDsaPrivateKey? decodedPrivateKey));
        Assert.Same(algorithm, decodedPrivateKey.Algorithm);
        Assert.Equal(privateKey, decodedPrivateKey.GetEncoded());
        Assert.Equal(publicKey, decodedPrivateKey.PublicKey.GetEncoded());

        byte[] signature = CompositeMlDsaSigner.Sign(decodedPrivateKey, Message, Context);
        Assert.True(CompositeMlDsaSigner.Verify(decodedPublicKey, Message, Context, signature));

        Assert.True(CompositeMlDsaSignature.TryDecode(algorithm, signature, out CompositeMlDsaSignature? parts));
        Assert.Equal(signature[..row.MlDsaSignatureLength], parts.GetMlDsaSignature());
        Assert.Equal(signature[row.MlDsaSignatureLength..], parts.GetTraditionalSignature());
        Assert.Equal(signature, parts.GetEncoded());
    }

    [Theory]
    [MemberData(nameof(QuickToGenerateNames))]
    public void A_generated_key_pair_signs_and_round_trips(string name)
        => A_generated_key_pair_is_sound(name);

    [Theory]
    [Trait(TestTier.Name, TestTier.Slow)]
    [MemberData(nameof(SlowToGenerateNames))]
    public void A_generated_key_pair_with_a_large_RSA_key_signs_and_round_trips(string name)
        => A_generated_key_pair_is_sound(name);

    [Fact]
    public void Two_generated_key_pairs_share_no_component()
    {
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.MlDsa65EcdsaP256Sha512;

        byte[] first = CompositeMlDsaPrivateKey.Generate(algorithm).GetEncoded();
        byte[] second = CompositeMlDsaPrivateKey.Generate(algorithm).GetEncoded();

        Assert.NotEqual(first[..32], second[..32]);
        Assert.NotEqual(first[32..], second[32..]);
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_truncated_or_extended_key_or_signature_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        CompositeMlDsaAlgorithm algorithm = key.Algorithm;
        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] privateKey = key.GetEncoded();
        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, Context);

        Assert.False(CompositeMlDsaPublicKey.TryDecode(algorithm, null, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(algorithm, Array.Empty<byte>(), out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(algorithm, publicKey[..row.MlDsaPublicKeyLength], out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(algorithm, publicKey[..^1], out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(algorithm, [.. publicKey, 0x00], out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(algorithm, publicKey[1..], out _));

        Assert.False(CompositeMlDsaPrivateKey.TryDecode(algorithm, null, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(algorithm, Array.Empty<byte>(), out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(algorithm, privateKey[..32], out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(algorithm, privateKey[..^1], out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(algorithm, [.. privateKey, 0x00], out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(algorithm, privateKey[1..], out _));

        Assert.False(CompositeMlDsaSignature.TryDecode(algorithm, null, out _));
        Assert.False(CompositeMlDsaSignature.TryDecode(algorithm, Array.Empty<byte>(), out _));
        Assert.False(CompositeMlDsaSignature.TryDecode(algorithm, signature[..row.MlDsaSignatureLength], out _));
        Assert.False(CompositeMlDsaSignature.TryDecode(algorithm, signature[..^1], out _));
        Assert.False(CompositeMlDsaSignature.TryDecode(algorithm, [.. signature, 0x00], out _));
    }

    [Theory]
    [MemberData(nameof(CompositePinned.EcdsaNames), MemberType = typeof(CompositePinned))]
    public void An_ECDSA_public_key_on_another_curve_or_in_another_point_form_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] mlDsaPublicKey = publicKey[..row.MlDsaPublicKeyLength];
        byte[] point = publicKey[row.MlDsaPublicKeyLength..];
        int fieldLength = FieldLength(row.Curve);

        foreach (string otherCurve in CurveAlgorithms.Keys.Where(curve => curve != row.Curve))
        {
            PinnedCompositeAlgorithm otherRow = CompositePinned.Row(CurveAlgorithms[otherCurve]);
            byte[] otherPoint = CompositeTestKeys.For(otherRow.Name).PublicKey.GetEncoded()[otherRow.MlDsaPublicKeyLength..];
            Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, [.. mlDsaPublicKey, .. otherPoint], out _), otherCurve);
        }

        byte[] compressed = [(byte)(0x02 + (point[^1] & 1)), .. point[1..(1 + fieldLength)]];
        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, [.. mlDsaPublicKey, .. compressed], out _));

        byte[] hybrid = (byte[])point.Clone();
        hybrid[0] = (byte)(0x06 + (point[^1] & 1));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, [.. mlDsaPublicKey, .. hybrid], out _));

        byte[] offCurve = (byte[])point.Clone();
        offCurve[^1] ^= 0x01;
        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, [.. mlDsaPublicKey, .. offCurve], out _));

        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, [.. mlDsaPublicKey, 0x00], out _));
    }

    [Theory]
    [MemberData(nameof(CompositePinned.EcdsaNames), MemberType = typeof(CompositePinned))]
    public void An_ECDSA_private_key_is_an_ECPrivateKey_with_the_named_curve_and_no_public_key(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        byte[] traditionalPrivateKey = CompositeTestKeys.For(name).GetEncoded()[32..];
        int fieldLength = FieldLength(row.Curve);

        // SEQUENCE { INTEGER 1, OCTET STRING scalar, [0] { OBJECT IDENTIFIER curve } }
        string start = row.Curve switch
        {
            "secp256r1" => "3031" + "020101" + "0420",
            "secp384r1" => "303E" + "020101" + "0430",
            "secp521r1" => "3050" + "020101" + "0442",
            "brainpoolP256r1" => "3032" + "020101" + "0420",
            "brainpoolP384r1" => "3042" + "020101" + "0430",
            _ => throw new InvalidOperationException(),
        };
        string end = row.Curve switch
        {
            "secp256r1" => "A00A" + "06082A8648CE3D030107",
            "secp384r1" => "A007" + "06052B81040022",
            "secp521r1" => "A007" + "06052B81040023",
            "brainpoolP256r1" => "A00B" + "06092B2403030208010107",
            "brainpoolP384r1" => "A00B" + "06092B240303020801010B",
            _ => throw new InvalidOperationException(),
        };

        string hex = Convert.ToHexString(traditionalPrivateKey);
        Assert.StartsWith(start, hex);
        Assert.EndsWith(end, hex);
        Assert.Equal(start.Length / 2 + fieldLength + end.Length / 2, traditionalPrivateKey.Length);

        ECPrivateKeyStructure parsed = ECPrivateKeyStructure.GetInstance(traditionalPrivateKey);
        Assert.Null(parsed.PublicKey);
        Assert.IsType<DerObjectIdentifier>(parsed.Parameters.ToAsn1Object());
    }

    [Theory]
    [MemberData(nameof(CompositePinned.EcdsaNames), MemberType = typeof(CompositePinned))]
    public void An_ECDSA_private_key_in_another_form_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] privateKey = key.GetEncoded();
        byte[] seed = privateKey[..32];
        byte[] publicPoint = key.PublicKey.GetEncoded()[row.MlDsaPublicKeyLength..];
        int orderBits = FieldLength(row.Curve) == 66 ? 521 : FieldLength(row.Curve) * 8;
        BigInteger d = ECPrivateKeyStructure.GetInstance(privateKey[32..]).GetKey();
        DerObjectIdentifier curveOid = CurveOid(row.Curve);

        // The same structure through BouncyCastle's own type decodes, so the cases below fail for their one difference.
        byte[] same = new ECPrivateKeyStructure(orderBits, d, curveOid).GetEncoded(Asn1Encodable.Der);
        Assert.Equal(privateKey[32..], same);
        Assert.True(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. same], out _));

        foreach (string otherCurve in CurveAlgorithms.Keys.Where(curve => curve != row.Curve))
        {
            byte[] otherKey = CompositeTestKeys.For(CurveAlgorithms[otherCurve]).GetEncoded()[32..];
            Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. otherKey], out _), otherCurve);

            byte[] relabeled = new ECPrivateKeyStructure(orderBits, d, CurveOid(otherCurve)).GetEncoded(Asn1Encodable.Der);
            Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. relabeled], out _), otherCurve);
        }

        byte[] withPublicKey = new ECPrivateKeyStructure(orderBits, d, new DerBitString(publicPoint), curveOid).GetEncoded(Asn1Encodable.Der);
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. withPublicKey], out _));

        byte[] withoutCurve = new ECPrivateKeyStructure(orderBits, d).GetEncoded(Asn1Encodable.Der);
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. withoutCurve], out _));

        byte[] shortScalar = new DerSequence(
            DerInteger.ValueOf(1),
            new DerOctetString(new byte[] { 0x01 }),
            new DerTaggedObject(true, 0, curveOid)).GetEncoded(Asn1Encodable.Der);
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. shortScalar], out _));

        byte[] zeroScalar = new ECPrivateKeyStructure(orderBits, BigInteger.Zero, curveOid).GetEncoded(Asn1Encodable.Der);
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. zeroScalar], out _));
    }

    /// <summary>
    /// An RSA public exponent of 1 makes every signature verify, and an even one is no RSA key:
    /// both are refused, while 3 and 65537 decode.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositePinned.RsaNames), MemberType = typeof(CompositePinned))]
    public void An_RSA_public_key_with_an_exponent_of_one_or_an_even_exponent_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] mlDsaPublicKey = publicKey[..row.MlDsaPublicKeyLength];
        var modulus = RsaPublicKeyStructure.GetInstance(publicKey[row.MlDsaPublicKeyLength..]).Modulus;

        byte[] WithExponent(int exponent) =>
            [.. mlDsaPublicKey, .. new RsaPublicKeyStructure(modulus, Org.BouncyCastle.Math.BigInteger.ValueOf(exponent)).GetEncoded(Asn1Encodable.Der)];

        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, WithExponent(1), out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, WithExponent(2), out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, WithExponent(65536), out _));
        Assert.True(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, WithExponent(3), out _));
        Assert.True(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, WithExponent(65537), out _));
    }

    [Theory]
    [MemberData(nameof(CompositePinned.RsaNames), MemberType = typeof(CompositePinned))]
    public void An_RSA_key_of_another_size_or_not_in_DER_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] privateKey = key.GetEncoded();
        byte[] mlDsaPublicKey = publicKey[..row.MlDsaPublicKeyLength];
        byte[] rsaPublicKey = publicKey[row.MlDsaPublicKeyLength..];
        byte[] seed = privateKey[..32];
        byte[] rsaPrivateKey = privateKey[32..];

        foreach (int otherBits in new[] { 2048, 3072, 4096 }.Where(bits => bits != row.RsaBits))
        {
            var other = CompositeTestKeys.Rsa(otherBits);
            var otherPublic = (RsaKeyParameters)other.Public;
            byte[] otherPublicKey = new RsaPublicKeyStructure(otherPublic.Modulus, otherPublic.Exponent).GetEncoded(Asn1Encodable.Der);
            Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, [.. mlDsaPublicKey, .. otherPublicKey], out _));
            Assert.False(CompositeMlDsaPrivateKey.TryDecode(
                key.Algorithm, [.. seed, .. CompositeTestKeys.EncodeRsaPrivateKey(other.Private)], out _));
        }

        // Both structures start with SEQUENCE and a two-byte length (30 82 xx xx). The same
        // length written in three bytes (30 83 00 xx xx) is valid BER and is not DER.
        Assert.Equal(0x82, rsaPublicKey[1]);
        Assert.Equal(0x82, rsaPrivateKey[1]);
        byte[] berPublicKey = [0x30, 0x83, 0x00, .. rsaPublicKey[2..]];
        byte[] berPrivateKey = [0x30, 0x83, 0x00, .. rsaPrivateKey[2..]];
        Assert.False(CompositeMlDsaPublicKey.TryDecode(key.Algorithm, [.. mlDsaPublicKey, .. berPublicKey], out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. berPrivateKey], out _));

        // RSAPrivateKey: version 0 is the only one accepted, and the modulus must be the product of the primes.
        RsaPrivateKeyStructure structure = RsaPrivateKeyStructure.GetInstance(rsaPrivateKey);
        Assert.Equal("020100", Convert.ToHexString(rsaPrivateKey[4..7]));
        byte[] versionOne = (byte[])rsaPrivateKey.Clone();
        versionOne[6] = 0x01;
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. versionOne], out _));

        byte[] wrongModulus = new RsaPrivateKeyStructure(
            structure.Modulus.Add(BigInteger.Two), structure.PublicExponent, structure.PrivateExponent,
            structure.Prime1, structure.Prime2, structure.Exponent1, structure.Exponent2, structure.Coefficient)
            .GetEncoded(Asn1Encodable.Der);
        Assert.False(CompositeMlDsaPrivateKey.TryDecode(key.Algorithm, [.. seed, .. wrongModulus], out _));

        // .NET reads the two structures in full, as RFC 8017 defines them.
        using RSA rsa = RSA.Create();
        rsa.ImportRSAPrivateKey(rsaPrivateKey, out int privateBytesRead);
        Assert.Equal(rsaPrivateKey.Length, privateBytesRead);
        Assert.Equal(rsaPublicKey, rsa.ExportRSAPublicKey());
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_SubjectPublicKeyInfo_has_the_object_identifier_alone_and_the_raw_key(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPublicKey key = CompositeTestKeys.For(name).PublicKey;
        byte[] publicKey = key.GetEncoded();
        byte[] algorithmIdentifier = AlgorithmIdentifierDer(row);

        byte[] subjectPublicKeyInfo = key.GetSubjectPublicKeyInfo();

        // SEQUENCE { SEQUENCE { OBJECT IDENTIFIER }, BIT STRING with no unused bits }
        byte[] expected = Der(0x30, [.. algorithmIdentifier, .. Der(0x03, [0x00, .. publicKey])]);
        Assert.Equal(expected, subjectPublicKeyInfo);

        SubjectPublicKeyInfo parsed = SubjectPublicKeyInfo.GetInstance(subjectPublicKeyInfo);
        Assert.Equal(row.Oid, parsed.Algorithm.Algorithm.Id);
        Assert.Null(parsed.Algorithm.Parameters);
        Assert.Equal(publicKey, parsed.PublicKey.GetOctets());

        Assert.True(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(subjectPublicKeyInfo, out CompositeMlDsaPublicKey? decoded));
        Assert.Same(key.Algorithm, decoded.Algorithm);
        Assert.Equal(publicKey, decoded.GetEncoded());
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_SubjectPublicKeyInfo_in_another_form_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        byte[] publicKey = CompositeTestKeys.For(name).PublicKey.GetEncoded();
        byte[] algorithmIdentifier = AlgorithmIdentifierDer(row);
        byte[] oid = algorithmIdentifier[2..];
        byte[] bitString = Der(0x03, [0x00, .. publicKey]);
        byte[] good = Der(0x30, [.. algorithmIdentifier, .. bitString]);
        Assert.True(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(good, out _));

        byte[] withNullParameters = Der(0x30, [.. Der(0x30, [.. oid, 0x05, 0x00]), .. bitString]);
        byte[] withUnusedBits = Der(0x30, [.. algorithmIdentifier, .. Der(0x03, [0x01, .. publicKey[..^1], (byte)(publicKey[^1] & 0xFE)])]);
        byte[] withUnknownOid = Der(0x30, [.. Der(0x30, Convert.FromHexString("0609608648016503040312")), .. bitString]);
        byte[] withNeighboringOid = Der(0x30, [.. Der(0x30, Convert.FromHexString("06082B0601050507063B")), .. bitString]);
        byte[] withOctetString = Der(0x30, [.. algorithmIdentifier, .. Der(0x04, publicKey)]);
        byte[] withThirdElement = Der(0x30, [.. algorithmIdentifier, .. bitString, 0x05, 0x00]);
        byte[] withShortKey = Der(0x30, [.. algorithmIdentifier, .. Der(0x03, [0x00, .. publicKey[..^1]])]);

        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(null, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(Array.Empty<byte>(), out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(withNullParameters, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(withUnusedBits, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(withUnknownOid, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(withNeighboringOid, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(withOctetString, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(withThirdElement, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(withShortKey, out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo([.. good, 0x00], out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(good[..^1], out _));
        Assert.False(CompositeMlDsaPublicKey.TryDecodeSubjectPublicKeyInfo(publicKey, out _));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_PKCS8_structure_has_the_object_identifier_alone_and_the_raw_key(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] privateKey = key.GetEncoded();
        byte[] algorithmIdentifier = AlgorithmIdentifierDer(row);

        byte[] pkcs8 = key.GetPkcs8();

        // SEQUENCE { INTEGER 0, SEQUENCE { OBJECT IDENTIFIER }, OCTET STRING }
        byte[] expected = Der(0x30, [0x02, 0x01, 0x00, .. algorithmIdentifier, .. Der(0x04, privateKey)]);
        Assert.Equal(expected, pkcs8);

        PrivateKeyInfo parsed = PrivateKeyInfo.GetInstance(pkcs8);
        Assert.Equal(row.Oid, parsed.PrivateKeyAlgorithm.Algorithm.Id);
        Assert.Null(parsed.PrivateKeyAlgorithm.Parameters);
        Assert.Equal(privateKey, parsed.PrivateKey.GetOctets());
        Assert.Null(parsed.Attributes);
        Assert.Null(parsed.PublicKey);

        Assert.True(CompositeMlDsaPrivateKey.TryDecodePkcs8(pkcs8, out CompositeMlDsaPrivateKey? decoded));
        Assert.Same(key.Algorithm, decoded.Algorithm);
        Assert.Equal(privateKey, decoded.GetEncoded());
        Assert.Equal(pkcs8, decoded.GetPkcs8());
        Assert.Equal(key.PublicKey.GetEncoded(), decoded.PublicKey.GetEncoded());
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_PKCS8_structure_in_another_form_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        byte[] privateKey = CompositeTestKeys.For(name).GetEncoded();
        byte[] algorithmIdentifier = AlgorithmIdentifierDer(row);
        byte[] oid = algorithmIdentifier[2..];
        byte[] octetString = Der(0x04, privateKey);
        byte[] good = Der(0x30, [0x02, 0x01, 0x00, .. algorithmIdentifier, .. octetString]);
        Assert.True(CompositeMlDsaPrivateKey.TryDecodePkcs8(good, out _));

        byte[] withNullParameters = Der(0x30, [0x02, 0x01, 0x00, .. Der(0x30, [.. oid, 0x05, 0x00]), .. octetString]);
        byte[] withVersionOne = Der(0x30, [0x02, 0x01, 0x01, .. algorithmIdentifier, .. octetString]);
        byte[] withAttributes = Der(0x30, [0x02, 0x01, 0x00, .. algorithmIdentifier, .. octetString, 0xA0, 0x00]);
        byte[] withUnknownOid = Der(0x30, [0x02, 0x01, 0x00, .. Der(0x30, Convert.FromHexString("0609608648016503040312")), .. octetString]);
        byte[] withNestedOctetString = Der(0x30, [0x02, 0x01, 0x00, .. algorithmIdentifier, .. Der(0x04, octetString)]);
        byte[] withShortKey = Der(0x30, [0x02, 0x01, 0x00, .. algorithmIdentifier, .. Der(0x04, privateKey[..^1])]);

        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(null, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(Array.Empty<byte>(), out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(withNullParameters, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(withVersionOne, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(withAttributes, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(withUnknownOid, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(withNestedOctetString, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(withShortKey, out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8([.. good, 0x00], out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(good[..^1], out _));
        Assert.False(CompositeMlDsaPrivateKey.TryDecodePkcs8(privateKey, out _));
    }

    [Theory]
    [MemberData(nameof(CompositePinned.EcdsaNames), MemberType = typeof(CompositePinned))]
    public void An_ECDSA_signature_that_is_not_DER_or_has_bytes_after_it_is_refused(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, Context);
        byte[] mlDsaSignature = signature[..row.MlDsaSignatureLength];
        byte[] ecdsaSignature = signature[row.MlDsaSignatureLength..];

        Asn1Sequence sequence = Asn1Sequence.GetInstance(ecdsaSignature);
        BigInteger r = ((DerInteger)sequence[0]).PositiveValue;
        BigInteger s = ((DerInteger)sequence[1]).PositiveValue;
        byte[] rBytes = r.ToByteArrayUnsigned();
        byte[] sBytes = s.ToByteArrayUnsigned();

        // The same two integers, r with a needless leading zero byte: valid BER, not DER.
        byte[] paddedR = Der(0x02, [0x00, 0x00, .. rBytes]);
        byte[] plainS = Der(0x02, (sBytes[0] & 0x80) != 0 ? [0x00, .. sBytes] : sBytes);
        byte[] notDer = Der(0x30, [.. paddedR, .. plainS]);

        // Fixed-length r || s, the form that IEEE P1363 and JOSE use.
        int fieldLength = FieldLength(row.Curve);
        byte[] plain = new byte[2 * fieldLength];
        rBytes.CopyTo(plain, fieldLength - rBytes.Length);
        sBytes.CopyTo(plain, 2 * fieldLength - sBytes.Length);

        foreach (byte[] candidate in new[] { notDer, plain, [.. ecdsaSignature, 0x00], ecdsaSignature[..^1] })
        {
            byte[] composite = [.. mlDsaSignature, .. candidate];
            Assert.False(CompositeMlDsaSignature.TryDecode(key.Algorithm, composite, out _));
            Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, composite));
        }

        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, signature));
    }

    private static void A_generated_key_pair_is_sound(string name)
    {
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.FindByName(name)!;
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);

        CompositeMlDsaPrivateKey key = CompositeMlDsaPrivateKey.Generate(algorithm);
        byte[] privateKey = key.GetEncoded();
        byte[] publicKey = key.PublicKey.GetEncoded();

        Assert.Same(algorithm, key.Algorithm);
        Assert.Same(algorithm, key.PublicKey.Algorithm);
        Assert.NotEqual(new byte[32], privateKey[..32]);

        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, Context);
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, signature));
        Assert.True(IndependentComposite.Verify(row, publicKey, Message, Context, signature));

        Assert.True(CompositeMlDsaPrivateKey.TryDecode(algorithm, privateKey, out CompositeMlDsaPrivateKey? decoded));
        Assert.Equal(privateKey, decoded.GetEncoded());
        Assert.Equal(publicKey, decoded.PublicKey.GetEncoded());
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, CompositeMlDsaSigner.Sign(decoded, Message, Context)));
    }

    /// <summary>One algorithm for each curve, to borrow keys on that curve from.</summary>
    private static readonly Dictionary<string, string> CurveAlgorithms = new()
    {
        ["secp256r1"] = "id-MLDSA44-ECDSA-P256-SHA256",
        ["secp384r1"] = "id-MLDSA65-ECDSA-P384-SHA512",
        ["secp521r1"] = "id-MLDSA87-ECDSA-P521-SHA512",
        ["brainpoolP256r1"] = "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512",
        ["brainpoolP384r1"] = "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512",
    };

    private static int FieldLength(string curve) => curve switch
    {
        "secp256r1" or "brainpoolP256r1" => 32,
        "secp384r1" or "brainpoolP384r1" => 48,
        "secp521r1" => 66,
        _ => throw new InvalidOperationException(),
    };

    private static int EcPrivateKeyLength(string curve) => curve switch
    {
        "secp256r1" => 51,
        "secp384r1" => 64,
        "secp521r1" => 82,
        "brainpoolP256r1" => 52,
        "brainpoolP384r1" => 68,
        _ => throw new InvalidOperationException(),
    };

    private static DerObjectIdentifier CurveOid(string curve) => new(curve switch
    {
        "secp256r1" => "1.2.840.10045.3.1.7",
        "secp384r1" => "1.3.132.0.34",
        "secp521r1" => "1.3.132.0.35",
        "brainpoolP256r1" => "1.3.36.3.3.2.8.1.1.7",
        "brainpoolP384r1" => "1.3.36.3.3.2.8.1.1.11",
        _ => throw new InvalidOperationException(),
    });

    /// <summary>
    /// The DER of the algorithm identifier with the parameters absent: SEQUENCE { OBJECT
    /// IDENTIFIER 1.3.6.1.5.5.7.6.N }, where N is 37 to 54 and fits one byte.
    /// </summary>
    private static byte[] AlgorithmIdentifierDer(PinnedCompositeAlgorithm row)
    {
        int lastArc = int.Parse(row.Oid[(row.Oid.LastIndexOf('.') + 1)..], System.Globalization.CultureInfo.InvariantCulture);
        Assert.InRange(lastArc, 37, 54);

        byte[] oid = Convert.FromHexString(CompositeOidDerStart);
        oid[^1] = (byte)lastArc;
        return [0x30, 0x0A, .. oid];
    }

    /// <summary>Writes one DER element: the tag, the shortest length and the content.</summary>
    private static byte[] Der(byte tag, byte[] content)
    {
        if (content.Length < 0x80)
            return [tag, (byte)content.Length, .. content];
        if (content.Length < 0x100)
            return [tag, 0x81, (byte)content.Length, .. content];
        return [tag, 0x82, (byte)(content.Length >> 8), (byte)content.Length, .. content];
    }
}
