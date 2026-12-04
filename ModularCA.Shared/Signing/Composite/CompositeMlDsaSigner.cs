using Org.BouncyCastle.Crypto.Digests;

namespace ModularCA.Shared.Signing.Composite;

/// <summary>
/// Composite ML-DSA signature generation and verification as RFC 10073 §3.2 and §3.3 define
/// them. Both component signatures are made over the message representative
/// <c>M' = Prefix || Label || len(ctx) || ctx || PH(M)</c>, and a composite signature is valid
/// only when both verify.
/// </summary>
public static class CompositeMlDsaSigner
{
    /// <summary>
    /// Signs a message (RFC 10073 §3.2). The result is <c>mldsaSig || tradSig</c>. A null
    /// context means the empty context.
    /// </summary>
    /// <exception cref="ArgumentException">The context is longer than 255 bytes.</exception>
    public static byte[] Sign(CompositeMlDsaPrivateKey privateKey, byte[] message, byte[]? context)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(message);

        byte[] preHash = ComputePreHash(privateKey.Algorithm, message);
        return SignPreHashed(privateKey, preHash, context);
    }

    /// <summary>
    /// Signs a message whose pre-hash PH(M) the caller has already computed (RFC 10073 §10.5).
    /// The result is the same kind of signature <see cref="Sign"/> produces. The signature is
    /// verified under the key's own public key before it is returned.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The context is longer than 255 bytes, or the pre-hash does not have the length of the
    /// algorithm's pre-hash function.
    /// </exception>
    public static byte[] SignPreHashed(CompositeMlDsaPrivateKey privateKey, byte[] preHash, byte[]? context)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(preHash);

        CompositeMlDsaAlgorithm algorithm = privateKey.Algorithm;
        byte[] messageRepresentative = ComputeMessageRepresentativeFromPreHash(algorithm, preHash, context);

        byte[] mlDsaSignature = CompositeMlDsaComponent.Sign(algorithm, privateKey.MlDsaKey, messageRepresentative);
        byte[] traditionalSignature = CompositeTraditionalComponent.Sign(algorithm, privateKey.TraditionalKey, messageRepresentative);

        if (mlDsaSignature.Length != algorithm.MlDsaSignatureLength)
            throw new InvalidOperationException("The ML-DSA signature does not have the length the parameter set fixes.");
        if (!CompositeTraditionalComponent.HasValidSignatureEncoding(algorithm, traditionalSignature))
            throw new InvalidOperationException("The traditional signature does not have the encoding the algorithm requires.");

        byte[] signature = new byte[mlDsaSignature.Length + traditionalSignature.Length];
        Buffer.BlockCopy(mlDsaSignature, 0, signature, 0, mlDsaSignature.Length);
        Buffer.BlockCopy(traditionalSignature, 0, signature, mlDsaSignature.Length, traditionalSignature.Length);

        // A signature that does not verify is never released: a computation fault in either half
        // would otherwise hand out a signature that leaks about the key or simply does not hold.
        if (!VerifyPreHashed(privateKey.PublicKey, preHash, context, signature))
            throw new InvalidOperationException("The composite signature did not verify under its own public key.");
        return signature;
    }

    /// <summary>
    /// Verifies a composite signature over a message (RFC 10073 §3.3). Returns true only when
    /// both the ML-DSA signature and the traditional signature verify. Returns false for a null
    /// or malformed signature and never throws for one. A null context means the empty context.
    /// </summary>
    /// <exception cref="ArgumentException">The context is longer than 255 bytes.</exception>
    public static bool Verify(CompositeMlDsaPublicKey publicKey, byte[] message, byte[]? context, byte[]? signature)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(message);

        byte[] preHash = ComputePreHash(publicKey.Algorithm, message);
        return VerifyPreHashed(publicKey, preHash, context, signature);
    }

    /// <summary>
    /// Verifies a composite signature with a serialized public key (<c>mldsaPK || tradPK</c>).
    /// Returns false when the key does not decode for the algorithm, and otherwise behaves as
    /// the overload that takes a decoded key.
    /// </summary>
    /// <exception cref="ArgumentException">The context is longer than 255 bytes.</exception>
    public static bool Verify(
        CompositeMlDsaAlgorithm algorithm,
        byte[]? encodedPublicKey,
        byte[] message,
        byte[]? context,
        byte[]? signature)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(message);
        ThrowIfContextTooLong(context);

        if (!CompositeMlDsaPublicKey.TryDecode(algorithm, encodedPublicKey, out CompositeMlDsaPublicKey? publicKey))
            return false;
        return Verify(publicKey, message, context, signature);
    }

    /// <summary>
    /// Verifies a composite signature over a message whose pre-hash PH(M) the caller has already
    /// computed (RFC 10073 §10.5). Returns false for a pre-hash of the wrong length and for a
    /// null or malformed signature.
    /// </summary>
    /// <exception cref="ArgumentException">The context is longer than 255 bytes.</exception>
    public static bool VerifyPreHashed(CompositeMlDsaPublicKey publicKey, byte[] preHash, byte[]? context, byte[]? signature)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentNullException.ThrowIfNull(preHash);
        ThrowIfContextTooLong(context);

        CompositeMlDsaAlgorithm algorithm = publicKey.Algorithm;
        if (preHash.Length != algorithm.PreHashLength)
            return false;
        if (!CompositeMlDsaSignature.TryDecode(algorithm, signature, out CompositeMlDsaSignature? parts))
            return false;

        byte[] messageRepresentative = ComputeMessageRepresentativeFromPreHash(algorithm, preHash, context);

        bool mlDsaValid = CompositeMlDsaComponent.Verify(
            algorithm, publicKey.MlDsaKey, messageRepresentative, parts.GetMlDsaSignature());
        bool traditionalValid = CompositeTraditionalComponent.Verify(
            algorithm, publicKey.TraditionalKey, messageRepresentative, parts.GetTraditionalSignature());

        return mlDsaValid && traditionalValid;
    }

    /// <summary>Computes the algorithm's pre-hash PH(M) of a message.</summary>
    public static byte[] ComputePreHash(CompositeMlDsaAlgorithm algorithm, byte[] message)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(message);

        byte[] preHash = new byte[algorithm.PreHashLength];
        switch (algorithm.PreHash)
        {
            case CompositePreHash.Sha256:
                var sha256 = new Sha256Digest();
                sha256.BlockUpdate(message, 0, message.Length);
                sha256.DoFinal(preHash, 0);
                return preHash;

            case CompositePreHash.Sha512:
                var sha512 = new Sha512Digest();
                sha512.BlockUpdate(message, 0, message.Length);
                sha512.DoFinal(preHash, 0);
                return preHash;

            case CompositePreHash.Shake256:
                var shake256 = new ShakeDigest(256);
                shake256.BlockUpdate(message, 0, message.Length);
                shake256.OutputFinal(preHash, 0, preHash.Length);
                return preHash;

            default:
                throw new InvalidOperationException("Unknown pre-hash.");
        }
    }

    /// <summary>
    /// Returns the message representative <c>M' = Prefix || Label || len(ctx) || ctx || PH(M)</c>
    /// for a message (RFC 10073 §2.2). It is what both component algorithms sign. A null context
    /// means the empty context.
    /// </summary>
    /// <exception cref="ArgumentException">The context is longer than 255 bytes.</exception>
    public static byte[] ComputeMessageRepresentative(CompositeMlDsaAlgorithm algorithm, byte[] message, byte[]? context)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(message);
        ThrowIfContextTooLong(context);

        byte[] preHash = ComputePreHash(algorithm, message);
        return ComputeMessageRepresentativeFromPreHash(algorithm, preHash, context);
    }

    /// <summary>
    /// Returns the message representative M' for a pre-hash PH(M) the caller has already
    /// computed. A null context means the empty context.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The context is longer than 255 bytes, or the pre-hash does not have the length of the
    /// algorithm's pre-hash function.
    /// </exception>
    public static byte[] ComputeMessageRepresentativeFromPreHash(CompositeMlDsaAlgorithm algorithm, byte[] preHash, byte[]? context)
    {
        ArgumentNullException.ThrowIfNull(algorithm);
        ArgumentNullException.ThrowIfNull(preHash);
        ThrowIfContextTooLong(context);
        if (preHash.Length != algorithm.PreHashLength)
            throw new ArgumentException($"The pre-hash must be {algorithm.PreHashLength} bytes for {algorithm.Name}.", nameof(preHash));

        byte[] prefix = CompositeMlDsaAlgorithm.GetPrefixBytes();
        byte[] label = algorithm.GetLabelBytes();
        byte[] contextBytes = context ?? Array.Empty<byte>();

        byte[] messageRepresentative = new byte[prefix.Length + label.Length + 1 + contextBytes.Length + preHash.Length];
        int offset = 0;

        Buffer.BlockCopy(prefix, 0, messageRepresentative, offset, prefix.Length);
        offset += prefix.Length;

        Buffer.BlockCopy(label, 0, messageRepresentative, offset, label.Length);
        offset += label.Length;

        messageRepresentative[offset] = (byte)contextBytes.Length;
        offset += 1;

        Buffer.BlockCopy(contextBytes, 0, messageRepresentative, offset, contextBytes.Length);
        offset += contextBytes.Length;

        Buffer.BlockCopy(preHash, 0, messageRepresentative, offset, preHash.Length);
        return messageRepresentative;
    }

    private static void ThrowIfContextTooLong(byte[]? context)
    {
        if (context is not null && context.Length > CompositeMlDsaAlgorithm.MaxContextLength)
            throw new ArgumentException(
                $"The context must be at most {CompositeMlDsaAlgorithm.MaxContextLength} bytes.", nameof(context));
    }
}
