using System.Diagnostics.CodeAnalysis;

namespace ModularCA.Shared.Signing.Composite;

/// <summary>
/// A Composite ML-DSA signature (RFC 10073 §4.3) split into its two parts: the ML-DSA signature
/// of fixed length, then the traditional signature.
/// </summary>
public sealed class CompositeMlDsaSignature
{
    private readonly byte[] _mlDsaSignature;
    private readonly byte[] _traditionalSignature;

    private CompositeMlDsaSignature(CompositeMlDsaAlgorithm algorithm, byte[] mlDsaSignature, byte[] traditionalSignature)
    {
        Algorithm = algorithm;
        _mlDsaSignature = mlDsaSignature;
        _traditionalSignature = traditionalSignature;
    }

    /// <summary>The composite algorithm the signature was split for.</summary>
    public CompositeMlDsaAlgorithm Algorithm { get; }

    /// <summary>Returns a copy of the ML-DSA signature.</summary>
    public byte[] GetMlDsaSignature() => (byte[])_mlDsaSignature.Clone();

    /// <summary>Returns a copy of the traditional signature.</summary>
    public byte[] GetTraditionalSignature() => (byte[])_traditionalSignature.Clone();

    /// <summary>
    /// Serializes the signature as <c>mldsaSig || tradSig</c> with no length prefixes (RFC 10073 §4.3).
    /// </summary>
    public byte[] GetEncoded()
    {
        byte[] encoded = new byte[_mlDsaSignature.Length + _traditionalSignature.Length];
        Buffer.BlockCopy(_mlDsaSignature, 0, encoded, 0, _mlDsaSignature.Length);
        Buffer.BlockCopy(_traditionalSignature, 0, encoded, _mlDsaSignature.Length, _traditionalSignature.Length);
        return encoded;
    }

    /// <summary>
    /// Deserializes <c>mldsaSig || tradSig</c> for the given algorithm, splitting on the fixed
    /// ML-DSA signature length. Returns false when the ML-DSA part is short or the traditional
    /// part does not have the length or encoding the algorithm requires. It checks the shape
    /// only; it does not verify anything.
    /// </summary>
    public static bool TryDecode(
        CompositeMlDsaAlgorithm algorithm,
        byte[]? encoded,
        [NotNullWhen(true)] out CompositeMlDsaSignature? signature)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        signature = null;

        if (encoded is null)
            return false;
        if (encoded.Length <= algorithm.MlDsaSignatureLength)
            return false;

        byte[] mlDsaSignature = new byte[algorithm.MlDsaSignatureLength];
        byte[] traditionalSignature = new byte[encoded.Length - algorithm.MlDsaSignatureLength];
        Buffer.BlockCopy(encoded, 0, mlDsaSignature, 0, mlDsaSignature.Length);
        Buffer.BlockCopy(encoded, mlDsaSignature.Length, traditionalSignature, 0, traditionalSignature.Length);

        if (!CompositeTraditionalComponent.HasValidSignatureEncoding(algorithm, traditionalSignature))
            return false;

        signature = new CompositeMlDsaSignature(algorithm, mlDsaSignature, traditionalSignature);
        return true;
    }
}
