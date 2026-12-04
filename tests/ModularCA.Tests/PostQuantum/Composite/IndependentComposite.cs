using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace ModularCA.Tests.PostQuantum.Composite;

/// <summary>
/// The construction of RFC 10073 written a second time, for the tests only. It works from the
/// pinned table and from serialized keys, and shares no code with the product: the pre-hash
/// comes from .NET, the traditional signers are looked up by their standard names, and the
/// message representative is built with a stream. It can also sign with a wrong label, which
/// the product cannot.
/// </summary>
internal static class IndependentComposite
{
    private const int SeedLength = 32;

    /// <summary>Computes PH(M) for the row's pre-hash.</summary>
    public static byte[] PreHash(PinnedCompositeAlgorithm row, byte[] message)
    {
        switch (row.PreHash)
        {
            case "SHA256":
                return SHA256.HashData(message);
            case "SHA512":
                return SHA512.HashData(message);
            case "SHAKE256":
                if (Shake256.IsSupported)
                    return Shake256.HashData(message, 64);
                var shake = new ShakeDigest(256);
                shake.BlockUpdate(message, 0, message.Length);
                byte[] output = new byte[64];
                shake.DoFinal(output, 0);
                return output;
            default:
                throw new InvalidOperationException();
        }
    }

    /// <summary>Builds <c>M' = Prefix || Label || len(ctx) || ctx || PH(M)</c>.</summary>
    public static byte[] MessageRepresentative(string label, byte[] context, byte[] preHash)
    {
        using var stream = new MemoryStream();
        stream.Write(Convert.FromHexString(CompositePinned.PrefixHex));
        stream.Write(Encoding.ASCII.GetBytes(label));
        stream.WriteByte(checked((byte)context.Length));
        stream.Write(context);
        stream.Write(preHash);
        return stream.ToArray();
    }

    /// <summary>
    /// Signs with a serialized composite private key (<c>seed || tradSK</c>). The label is a
    /// parameter so a test can sign under another algorithm's label.
    /// </summary>
    public static byte[] Sign(PinnedCompositeAlgorithm row, byte[] privateKey, byte[] message, byte[] context, string label)
    {
        byte[] representative = MessageRepresentative(label, context, PreHash(row, message));
        byte[] mlDsaSignature = SignMlDsa(row, privateKey[..SeedLength], representative, Encoding.ASCII.GetBytes(label));
        byte[] traditionalSignature = SignTraditional(row, privateKey[SeedLength..], representative);
        return [.. mlDsaSignature, .. traditionalSignature];
    }

    /// <summary>Verifies with a serialized composite public key (<c>mldsaPK || tradPK</c>).</summary>
    public static bool Verify(PinnedCompositeAlgorithm row, byte[] publicKey, byte[] message, byte[] context, byte[] signature)
    {
        byte[] representative = MessageRepresentative(row.Label, context, PreHash(row, message));
        bool mlDsaValid = VerifyMlDsa(
            row,
            publicKey[..row.MlDsaPublicKeyLength],
            representative,
            Encoding.ASCII.GetBytes(row.Label),
            signature[..row.MlDsaSignatureLength]);
        bool traditionalValid = VerifyTraditional(
            row,
            publicKey[row.MlDsaPublicKeyLength..],
            representative,
            signature[row.MlDsaSignatureLength..]);
        return mlDsaValid && traditionalValid;
    }

    /// <summary>Signs data with pure ML-DSA from a seed, under the given ML-DSA context string.</summary>
    public static byte[] SignMlDsa(PinnedCompositeAlgorithm row, byte[] seed, byte[] data, byte[] mlDsaContext)
    {
        MLDsaParameters parameters = MlDsaParameters(row);
        var signer = new MLDsaSigner(parameters, deterministic: false);
        signer.Init(true, new ParametersWithContext(MLDsaPrivateKeyParameters.FromSeed(parameters, seed), mlDsaContext));
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    /// <summary>Verifies a pure ML-DSA signature under the given ML-DSA context string.</summary>
    public static bool VerifyMlDsa(PinnedCompositeAlgorithm row, byte[] mlDsaPublicKey, byte[] data, byte[] mlDsaContext, byte[] signature)
    {
        MLDsaParameters parameters = MlDsaParameters(row);
        var signer = new MLDsaSigner(parameters, deterministic: false);
        signer.Init(false, new ParametersWithContext(MLDsaPublicKeyParameters.FromEncoding(parameters, mlDsaPublicKey), mlDsaContext));
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }

    /// <summary>Signs data with the row's traditional scheme and a serialized traditional private key.</summary>
    public static byte[] SignTraditional(PinnedCompositeAlgorithm row, byte[] traditionalPrivateKey, byte[] data)
    {
        ISigner signer = SignerUtilities.GetSigner(Mechanism(row));
        signer.Init(true, ParsePrivateKey(row, traditionalPrivateKey));
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    /// <summary>Verifies a signature of the row's traditional scheme with a serialized traditional public key.</summary>
    public static bool VerifyTraditional(PinnedCompositeAlgorithm row, byte[] traditionalPublicKey, byte[] data, byte[] signature)
    {
        ISigner signer = SignerUtilities.GetSigner(Mechanism(row));
        signer.Init(false, ParsePublicKey(row, traditionalPublicKey));
        signer.BlockUpdate(data, 0, data.Length);
        return signer.VerifySignature(signature);
    }

    private static MLDsaParameters MlDsaParameters(PinnedCompositeAlgorithm row) => row.MlDsa switch
    {
        44 => MLDsaParameters.ml_dsa_44,
        65 => MLDsaParameters.ml_dsa_65,
        87 => MLDsaParameters.ml_dsa_87,
        _ => throw new InvalidOperationException(),
    };

    /// <summary>
    /// The standard name of the traditional signature. BouncyCastle's RSASSA-PSS by name uses
    /// MGF1 with the same hash and a salt as long as the hash output, which is what RFC 10073
    /// asks for (SHA-256 with 32 bytes, SHA-384 with 48 bytes).
    /// </summary>
    private static string Mechanism(PinnedCompositeAlgorithm row) => row.Traditional switch
    {
        "RSA-PSS" => row.TraditionalHash + "withRSAandMGF1",
        "RSA-PKCS15" => row.TraditionalHash + "withRSA",
        "ECDSA" => row.TraditionalHash + "withECDSA",
        "Ed25519" => "Ed25519",
        "Ed448" => "Ed448",
        _ => throw new InvalidOperationException(),
    };

    private static AsymmetricKeyParameter ParsePrivateKey(PinnedCompositeAlgorithm row, byte[] encoded)
    {
        switch (row.Traditional)
        {
            case "RSA-PSS":
            case "RSA-PKCS15":
                return new RsaPrivateCrtKeyParameters(RsaPrivateKeyStructure.GetInstance(encoded));
            case "ECDSA":
                X9ECParameters curve = ECNamedCurveTable.GetByName(row.Curve);
                return new ECPrivateKeyParameters(ECPrivateKeyStructure.GetInstance(encoded).GetKey(), new ECDomainParameters(curve));
            case "Ed25519":
                return new Ed25519PrivateKeyParameters(encoded);
            case "Ed448":
                return new Ed448PrivateKeyParameters(encoded);
            default:
                throw new InvalidOperationException();
        }
    }

    private static AsymmetricKeyParameter ParsePublicKey(PinnedCompositeAlgorithm row, byte[] encoded)
    {
        switch (row.Traditional)
        {
            case "RSA-PSS":
            case "RSA-PKCS15":
                RsaPublicKeyStructure rsa = RsaPublicKeyStructure.GetInstance(encoded);
                return new RsaKeyParameters(false, rsa.Modulus, rsa.PublicExponent);
            case "ECDSA":
                X9ECParameters curve = ECNamedCurveTable.GetByName(row.Curve);
                return new ECPublicKeyParameters(curve.Curve.DecodePoint(encoded), new ECDomainParameters(curve));
            case "Ed25519":
                return new Ed25519PublicKeyParameters(encoded);
            case "Ed448":
                return new Ed448PublicKeyParameters(encoded);
            default:
                throw new InvalidOperationException();
        }
    }
}
