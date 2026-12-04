using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace ModularCA.Shared.Signing.Composite;

/// <summary>
/// The ML-DSA half of a Composite ML-DSA algorithm: pure ML-DSA (FIPS 204) over the message
/// representative M', with the algorithm's label as the ML-DSA context string (RFC 10073 §3.2,
/// §3.3).
/// </summary>
internal static class CompositeMlDsaComponent
{
    /// <summary>Returns the pure ML-DSA parameters of the algorithm's parameter set.</summary>
    internal static MLDsaParameters GetParameters(CompositeMlDsaAlgorithm algorithm) => algorithm.MlDsaParameterSet switch
    {
        CompositeMlDsaParameterSet.MlDsa44 => MLDsaParameters.ml_dsa_44,
        CompositeMlDsaParameterSet.MlDsa65 => MLDsaParameters.ml_dsa_65,
        CompositeMlDsaParameterSet.MlDsa87 => MLDsaParameters.ml_dsa_87,
        _ => throw new InvalidOperationException("Unknown ML-DSA parameter set."),
    };

    /// <summary>
    /// Signs the message representative M' with ML-DSA, hedged (randomized), using the
    /// algorithm's label as the context string.
    /// </summary>
    internal static byte[] Sign(CompositeMlDsaAlgorithm algorithm, MLDsaPrivateKeyParameters privateKey, byte[] messageRepresentative)
    {
        var signer = new MLDsaSigner(GetParameters(algorithm), deterministic: false);
        signer.Init(true, new ParametersWithContext(privateKey, algorithm.GetLabelBytes()));
        signer.BlockUpdate(messageRepresentative, 0, messageRepresentative.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// Verifies an ML-DSA signature over the message representative M' with the algorithm's label
    /// as the context string. Returns false for a signature of the wrong length, and never throws
    /// for a bad signature.
    /// </summary>
    internal static bool Verify(
        CompositeMlDsaAlgorithm algorithm,
        MLDsaPublicKeyParameters publicKey,
        byte[] messageRepresentative,
        byte[] signature)
    {
        if (signature.Length != algorithm.MlDsaSignatureLength)
            return false;

        try
        {
            var signer = new MLDsaSigner(GetParameters(algorithm), deterministic: false);
            signer.Init(false, new ParametersWithContext(publicKey, algorithm.GetLabelBytes()));
            signer.BlockUpdate(messageRepresentative, 0, messageRepresentative.Length);
            return signer.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }
}
