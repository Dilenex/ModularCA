using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// Composite ML-DSA signing and verification (RFC 10073 §3.2 and §3.3, roadmap item Q3.3) for
/// every supported algorithm: round trips, the cases that must fail, the pre-hashed forms and
/// the message representative M' against a second computation.
/// </summary>
public sealed class CompositeMlDsaSignVerifyTests
{
    private static readonly byte[] Message = Encoding.ASCII.GetBytes("A message for the composite signature tests.");
    private static readonly byte[] OtherMessage = Encoding.ASCII.GetBytes("A message for the composite signature tests!");
    private static readonly byte[] Context = Encoding.ASCII.GetBytes("example context");
    private static readonly byte[] OtherContext = Encoding.ASCII.GetBytes("example contexu");

    /// <summary>The names of the algorithms the library supports, as theory data.</summary>
    public static IEnumerable<object[]> SupportedNames => CompositeTestKeys.SupportedNames;

    /// <summary>The names of the RSA and NIST-curve ECDSA algorithms, which .NET can check on every platform.</summary>
    public static IEnumerable<object[]> RsaAndNistEcdsaNames => CompositePinned.Rows
        .Where(row => row.RsaBits != 0 || row.Curve.StartsWith("secp", StringComparison.Ordinal))
        .Select(row => new object[] { row.Name });

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_signature_verifies_with_an_empty_context_and_with_a_context(string name)
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);

        byte[] withoutContext = CompositeMlDsaSigner.Sign(key, Message, null);
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, null, withoutContext));
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Array.Empty<byte>(), withoutContext));

        byte[] withContext = CompositeMlDsaSigner.Sign(key, Message, Context);
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, withContext));
        Assert.True(CompositeMlDsaSigner.Verify(key.Algorithm, key.PublicKey.GetEncoded(), Message, Context, withContext));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_signature_fails_under_another_context_or_another_message(string name)
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);

        byte[] withContext = CompositeMlDsaSigner.Sign(key, Message, Context);
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, null, withContext));
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, OtherContext, withContext));
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, OtherMessage, Context, withContext));

        byte[] withoutContext = CompositeMlDsaSigner.Sign(key, Message, null);
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, withoutContext));
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, OtherMessage, null, withoutContext));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void The_product_and_the_second_construction_accept_each_others_signatures(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] privateKey = key.GetEncoded();
        byte[] publicKey = key.PublicKey.GetEncoded();

        byte[] fromProduct = CompositeMlDsaSigner.Sign(key, Message, Context);
        Assert.True(IndependentComposite.Verify(row, publicKey, Message, Context, fromProduct));

        byte[] fromSecond = IndependentComposite.Sign(row, privateKey, Message, Context, row.Label);
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, fromSecond));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_signature_made_under_another_algorithms_label_fails(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        int index = Array.IndexOf(CompositePinned.Rows, row);
        string otherLabel = CompositePinned.Rows[(index + 1) % CompositePinned.Rows.Length].Label;
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);

        // Both halves are honest signatures by the right keys, over a message representative
        // that carries the other label, with the other label as the ML-DSA context.
        byte[] underOtherLabel = IndependentComposite.Sign(row, key.GetEncoded(), Message, Context, otherLabel);

        Assert.NotEqual(row.Label, otherLabel);
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, underOtherLabel));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_flipped_bit_in_either_half_fails(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, Context);

        byte[] mlDsaTampered = (byte[])signature.Clone();
        mlDsaTampered[row.MlDsaSignatureLength / 2] ^= 0x01;
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, mlDsaTampered));

        byte[] traditionalTampered = (byte[])signature.Clone();
        traditionalTampered[^1] ^= 0x01;
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, traditionalTampered));

        byte[] traditionalStartTampered = (byte[])signature.Clone();
        traditionalStartTampered[row.MlDsaSignatureLength] ^= 0x01;
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, traditionalStartTampered));

        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, signature));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void An_ML_DSA_signature_made_without_the_label_as_context_fails(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] mlDsaPublicKey = publicKey[..row.MlDsaPublicKeyLength];
        byte[] traditionalPublicKey = publicKey[row.MlDsaPublicKeyLength..];
        byte[] seed = key.GetEncoded()[..32];

        byte[] representative = CompositeMlDsaSigner.ComputeMessageRepresentative(key.Algorithm, Message, Context);
        byte[] valid = CompositeMlDsaSigner.Sign(key, Message, Context);
        byte[] traditionalSignature = valid[row.MlDsaSignatureLength..];

        // A correct ML-DSA signature over the same M', but with the empty ML-DSA context.
        byte[] bareMlDsaSignature = IndependentComposite.SignMlDsa(row, seed, representative, Array.Empty<byte>());
        Assert.True(IndependentComposite.VerifyMlDsa(row, mlDsaPublicKey, representative, Array.Empty<byte>(), bareMlDsaSignature));
        Assert.True(IndependentComposite.VerifyTraditional(row, traditionalPublicKey, representative, traditionalSignature));

        byte[] swapped = [.. bareMlDsaSignature, .. traditionalSignature];
        Assert.Equal(valid.Length, swapped.Length);
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, swapped));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void One_valid_half_does_not_make_the_composite_valid(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] mlDsaPublicKey = publicKey[..row.MlDsaPublicKeyLength];
        byte[] traditionalPublicKey = publicKey[row.MlDsaPublicKeyLength..];
        byte[] label = Encoding.ASCII.GetBytes(row.Label);

        byte[] representative = CompositeMlDsaSigner.ComputeMessageRepresentative(key.Algorithm, Message, Context);
        byte[] valid = CompositeMlDsaSigner.Sign(key, Message, Context);
        byte[] other = CompositeMlDsaSigner.Sign(key, OtherMessage, Context);

        byte[] validMlDsa = valid[..row.MlDsaSignatureLength];
        byte[] validTraditional = valid[row.MlDsaSignatureLength..];
        byte[] otherMlDsa = other[..row.MlDsaSignatureLength];
        byte[] otherTraditional = other[row.MlDsaSignatureLength..];

        // The traditional half verifies on its own; the ML-DSA half belongs to another message.
        Assert.True(IndependentComposite.VerifyTraditional(row, traditionalPublicKey, representative, validTraditional));
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, [.. otherMlDsa, .. validTraditional]));

        // The ML-DSA half verifies on its own; the traditional half belongs to another message.
        Assert.True(IndependentComposite.VerifyMlDsa(row, mlDsaPublicKey, representative, label, validMlDsa));
        Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, [.. validMlDsa, .. otherTraditional]));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_context_of_255_bytes_works_and_a_longer_one_is_refused(string name)
    {
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] longest = new byte[255];
        byte[] tooLong = new byte[256];
        byte[] preHash = CompositeMlDsaSigner.ComputePreHash(key.Algorithm, Message);

        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, longest);
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, longest, signature));

        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.Sign(key, Message, tooLong));
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.SignPreHashed(key, preHash, tooLong));
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.Verify(key.PublicKey, Message, tooLong, signature));
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.Verify(key.Algorithm, key.PublicKey.GetEncoded(), Message, tooLong, signature));
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.VerifyPreHashed(key.PublicKey, preHash, tooLong, signature));
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.ComputeMessageRepresentative(key.Algorithm, Message, tooLong));
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.ComputeMessageRepresentativeFromPreHash(key.Algorithm, preHash, tooLong));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_malformed_signature_is_invalid_and_does_not_throw(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, Context);
        byte[] extended = [.. signature, 0x00];

        var malformed = new List<byte[]?>
        {
            null,
            Array.Empty<byte>(),
            new byte[] { 0x00 },
            signature[..row.MlDsaSignatureLength],
            signature[..(row.MlDsaSignatureLength + 1)],
            signature[..^1],
            extended,
            signature[1..],
            new byte[signature.Length],
            Enumerable.Repeat((byte)0xFF, signature.Length).ToArray(),
        };

        foreach (byte[]? candidate in malformed)
        {
            Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, candidate));
            Assert.False(CompositeMlDsaSigner.Verify(key.Algorithm, key.PublicKey.GetEncoded(), Message, Context, candidate));
        }
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void A_malformed_public_key_is_invalid_and_does_not_throw(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] publicKey = key.PublicKey.GetEncoded();
        byte[] signature = CompositeMlDsaSigner.Sign(key, Message, Context);
        byte[] extended = [.. publicKey, 0x00];

        var malformed = new List<byte[]?>
        {
            null,
            Array.Empty<byte>(),
            publicKey[..row.MlDsaPublicKeyLength],
            publicKey[..^1],
            extended,
            publicKey[1..],
            new byte[publicKey.Length],
        };

        foreach (byte[]? candidate in malformed)
            Assert.False(CompositeMlDsaSigner.Verify(key.Algorithm, candidate, Message, Context, signature));
    }

    [Theory]
    [MemberData(nameof(SupportedNames))]
    public void The_pre_hashed_forms_agree_with_the_message_forms(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);

        byte[] preHash = CompositeMlDsaSigner.ComputePreHash(key.Algorithm, Message);
        Assert.Equal(IndependentComposite.PreHash(row, Message), preHash);

        byte[] fromPreHash = CompositeMlDsaSigner.SignPreHashed(key, preHash, Context);
        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, fromPreHash));

        byte[] fromMessage = CompositeMlDsaSigner.Sign(key, Message, Context);
        Assert.True(CompositeMlDsaSigner.VerifyPreHashed(key.PublicKey, preHash, Context, fromMessage));

        byte[] wrongLength = preHash[..^1];
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.SignPreHashed(key, wrongLength, Context));
        Assert.Throws<ArgumentException>(() => CompositeMlDsaSigner.ComputeMessageRepresentativeFromPreHash(key.Algorithm, wrongLength, Context));
        Assert.False(CompositeMlDsaSigner.VerifyPreHashed(key.PublicKey, wrongLength, Context, fromMessage));
    }

    [Theory]
    [MemberData(nameof(CompositePinned.AllNames), MemberType = typeof(CompositePinned))]
    public void The_message_representative_equals_a_second_computation(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.FindByName(name)!;
        byte[] longest = Enumerable.Range(0, 255).Select(i => (byte)i).ToArray();

        foreach (byte[] context in new[] { Array.Empty<byte>(), Context, longest })
        {
            byte[] preHash = IndependentComposite.PreHash(row, Message);
            byte[] expected = IndependentComposite.MessageRepresentative(row.Label, context, preHash);

            Assert.Equal(expected, CompositeMlDsaSigner.ComputeMessageRepresentative(algorithm, Message, context));
            Assert.Equal(expected, CompositeMlDsaSigner.ComputeMessageRepresentativeFromPreHash(algorithm, preHash, context));
            Assert.Equal(32 + row.Label.Length + 1 + context.Length + preHash.Length, expected.Length);
        }

        Assert.Equal(
            CompositeMlDsaSigner.ComputeMessageRepresentative(algorithm, Message, Array.Empty<byte>()),
            CompositeMlDsaSigner.ComputeMessageRepresentative(algorithm, Message, null));
    }

    [Fact]
    public void The_message_representative_of_one_algorithm_is_pinned_byte_for_byte()
    {
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.FindByName("id-MLDSA44-ECDSA-P256-SHA256")!;

        // Prefix, then "COMPSIG-MLDSA44-ECDSA-P256-SHA256", then the context length, the context
        // and SHA-256 of the empty message.
        const string prefix = "436F6D706F73697465416C676F726974686D5369676E61747572657332303235";
        const string label = "434F4D505349472D4D4C44534134342D45434453412D503235362D534841323536";
        const string sha256OfNothing = "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855";

        Assert.Equal(
            prefix + label + "00" + sha256OfNothing,
            Convert.ToHexString(CompositeMlDsaSigner.ComputeMessageRepresentative(algorithm, Array.Empty<byte>(), null)));
        Assert.Equal(
            prefix + label + "03" + "A1B2C3" + sha256OfNothing,
            Convert.ToHexString(CompositeMlDsaSigner.ComputeMessageRepresentative(algorithm, Array.Empty<byte>(), new byte[] { 0xA1, 0xB2, 0xC3 })));
    }

    [Fact]
    public void The_pre_hashes_match_known_answers_for_the_empty_message()
    {
        byte[] nothing = Array.Empty<byte>();

        Assert.Equal(
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
            Convert.ToHexString(CompositeMlDsaSigner.ComputePreHash(CompositeMlDsaAlgorithm.MlDsa44EcdsaP256Sha256, nothing)));
        Assert.Equal(
            "CF83E1357EEFB8BDF1542850D66D8007D620E4050B5715DC83F4A921D36CE9CE47D0D13C5D85F2B0FF8318D2877EEC2F63B931BD47417A81A538327AF927DA3E",
            Convert.ToHexString(CompositeMlDsaSigner.ComputePreHash(CompositeMlDsaAlgorithm.MlDsa65EcdsaP384Sha512, nothing)));
        Assert.Equal(
            "46B9DD2B0BA88D13233B3FEB743EEB243FCD52EA62B81B82B50C27646ED5762FD75DC4DDD8C0F200CB05019D67B592F6FC821C49479AB48640292EACB3B7C4BE",
            Convert.ToHexString(CompositeMlDsaSigner.ComputePreHash(CompositeMlDsaAlgorithm.MlDsa87Ed448Shake256, nothing)));
    }

    [Fact]
    public void Signing_is_randomized_in_the_ML_DSA_half_and_Ed25519_stays_deterministic()
    {
        const string name = "id-MLDSA65-Ed25519-SHA512";
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);

        byte[] first = CompositeMlDsaSigner.Sign(key, Message, Context);
        byte[] second = CompositeMlDsaSigner.Sign(key, Message, Context);

        Assert.NotEqual(first[..row.MlDsaSignatureLength], second[..row.MlDsaSignatureLength]);
        Assert.Equal(first[row.MlDsaSignatureLength..], second[row.MlDsaSignatureLength..]);
    }

    [Fact]
    public void A_signature_does_not_verify_under_another_key_of_the_same_algorithm()
    {
        CompositeMlDsaAlgorithm algorithm = CompositeMlDsaAlgorithm.MlDsa65EcdsaP384Sha512;
        CompositeMlDsaPrivateKey signingKey = CompositeTestKeys.For(algorithm.Name);
        CompositeMlDsaPrivateKey otherKey = CompositeMlDsaPrivateKey.Generate(algorithm);

        byte[] signature = CompositeMlDsaSigner.Sign(signingKey, Message, Context);

        Assert.True(CompositeMlDsaSigner.Verify(signingKey.PublicKey, Message, Context, signature));
        Assert.False(CompositeMlDsaSigner.Verify(otherKey.PublicKey, Message, Context, signature));
    }

    [Theory]
    [MemberData(nameof(CompositePinned.RsaNames), MemberType = typeof(CompositePinned))]
    public void An_RSA_half_with_another_padding_hash_or_salt_length_fails(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        var rsaKey = new RsaPrivateCrtKeyParameters(RsaPrivateKeyStructure.GetInstance(key.GetEncoded()[32..]));
        byte[] representative = CompositeMlDsaSigner.ComputeMessageRepresentative(key.Algorithm, Message, Context);
        byte[] mlDsaSignature = CompositeMlDsaSigner.Sign(key, Message, Context)[..row.MlDsaSignatureLength];

        bool isPss = row.Traditional == "RSA-PSS";
        bool isSha256 = row.TraditionalHash == "SHA256";
        Func<IDigest> hash = isSha256 ? () => new Sha256Digest() : () => new Sha384Digest();
        Func<IDigest> otherHash = isSha256 ? () => new Sha384Digest() : () => new Sha256Digest();
        int saltLength = isSha256 ? 32 : 48;
        int otherSaltLength = isSha256 ? 48 : 32;

        ISigner pss = new PssSigner(new RsaBlindedEngine(), hash(), hash(), saltLength);
        ISigner pkcs1 = new RsaDigestSigner(hash());
        ISigner right = isPss ? pss : pkcs1;
        var wrong = new List<ISigner>
        {
            isPss ? pkcs1 : pss,
            new PssSigner(new RsaBlindedEngine(), hash(), hash(), saltLength - 1),
            new PssSigner(new RsaBlindedEngine(), hash(), hash(), 0),
            new PssSigner(new RsaBlindedEngine(), hash(), otherHash(), saltLength),
            new PssSigner(new RsaBlindedEngine(), otherHash(), otherHash(), otherSaltLength),
            new RsaDigestSigner(otherHash()),
        };

        byte[] SignWith(ISigner signer)
        {
            signer.Init(true, rsaKey);
            signer.BlockUpdate(representative, 0, representative.Length);
            return signer.GenerateSignature();
        }

        Assert.True(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, [.. mlDsaSignature, .. SignWith(right)]));
        foreach (ISigner signer in wrong)
            Assert.False(CompositeMlDsaSigner.Verify(key.PublicKey, Message, Context, [.. mlDsaSignature, .. SignWith(signer)]));
    }

    [Theory]
    [MemberData(nameof(RsaAndNistEcdsaNames))]
    public void The_traditional_half_verifies_with_the_cryptography_of_dotnet(string name)
    {
        PinnedCompositeAlgorithm row = CompositePinned.Row(name);
        CompositeMlDsaPrivateKey key = CompositeTestKeys.For(name);
        byte[] traditionalPublicKey = key.PublicKey.GetEncoded()[row.MlDsaPublicKeyLength..];
        byte[] traditionalSignature = CompositeMlDsaSigner.Sign(key, Message, Context)[row.MlDsaSignatureLength..];
        byte[] representative = IndependentComposite.MessageRepresentative(row.Label, Context, IndependentComposite.PreHash(row, Message));

        HashAlgorithmName hash = row.TraditionalHash switch
        {
            "SHA256" => HashAlgorithmName.SHA256,
            "SHA384" => HashAlgorithmName.SHA384,
            "SHA512" => HashAlgorithmName.SHA512,
            _ => throw new InvalidOperationException(),
        };

        if (row.RsaBits != 0)
        {
            using RSA rsa = RSA.Create();
            rsa.ImportRSAPublicKey(traditionalPublicKey, out int bytesRead);
            Assert.Equal(traditionalPublicKey.Length, bytesRead);
            Assert.Equal(row.RsaBits, rsa.KeySize);

            // RSASignaturePadding.Pss is MGF1 with the same hash and a salt as long as the hash
            // output: 32 bytes for SHA-256 and 48 bytes for SHA-384, as the pinned table says.
            if (row.Traditional == "RSA-PSS")
                Assert.Equal(hash == HashAlgorithmName.SHA256 ? 32 : 48, row.PssSalt);
            RSASignaturePadding padding = row.Traditional == "RSA-PSS" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
            Assert.True(rsa.VerifyData(representative, traditionalSignature, hash, padding));
        }
        else
        {
            int fieldLength = (traditionalPublicKey.Length - 1) / 2;
            var parameters = new ECParameters
            {
                Curve = row.Curve switch
                {
                    "secp256r1" => ECCurve.NamedCurves.nistP256,
                    "secp384r1" => ECCurve.NamedCurves.nistP384,
                    "secp521r1" => ECCurve.NamedCurves.nistP521,
                    _ => throw new InvalidOperationException(),
                },
                Q = new ECPoint
                {
                    X = traditionalPublicKey[1..(1 + fieldLength)],
                    Y = traditionalPublicKey[(1 + fieldLength)..],
                },
            };
            using ECDsa ecdsa = ECDsa.Create(parameters);
            Assert.True(ecdsa.VerifyData(representative, traditionalSignature, hash, DSASignatureFormat.Rfc3279DerSequence));
        }
    }
}
