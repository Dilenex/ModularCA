using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Security;

namespace ModularCA.Shared.Signing;

/// <summary>
/// Verifies signatures under one public key for the BouncyCastle structures that take an
/// <see cref="IVerifierFactoryProvider"/> (certificates, CRLs, PKCS#10 requests). A Composite
/// ML-DSA key (RFC 10073) is verified here, both halves, with the empty context that X.509 uses;
/// every other key is handed to BouncyCastle's <see cref="Asn1VerifierFactoryProvider"/>, and
/// a signature that verifier cannot process does not verify.
/// </summary>
public sealed class SignatureVerifierFactoryProvider : IVerifierFactoryProvider
{
    private readonly AsymmetricKeyParameter _publicKey;

    /// <summary>Creates a provider that verifies under <paramref name="publicKey"/>.</summary>
    public SignatureVerifierFactoryProvider(AsymmetricKeyParameter publicKey)
    {
        _publicKey = publicKey ?? throw new ArgumentNullException(nameof(publicKey));
    }

    /// <summary>
    /// The verifier for a signature the structure says is made with
    /// <paramref name="algorithmDetails"/>, an <see cref="AlgorithmIdentifier"/>. A composite key
    /// verifies only its own algorithm, named with the parameters absent; a composite algorithm
    /// is verified only by a composite key.
    /// </summary>
    /// <exception cref="InvalidKeyException">The key and the algorithm do not belong together, or a composite algorithm carries parameters.</exception>
    public IVerifierFactory CreateVerifierFactory(object algorithmDetails)
    {
        var algorithm = (AlgorithmIdentifier)algorithmDetails;
        CompositeMlDsaAlgorithm? named = CompositeMlDsaAlgorithm.FindByOid(algorithm.Algorithm.Id);

        if (_publicKey is not CompositeMlDsaPublicKey compositeKey)
        {
            if (named is not null)
                throw new InvalidKeyException($"The signature is {named.ProductName}; the key presented is not a key of that algorithm.");
            return new TotalVerifierFactory(new Asn1VerifierFactoryProvider(_publicKey).CreateVerifierFactory(algorithmDetails));
        }

        if (!ReferenceEquals(named, compositeKey.Algorithm))
            throw new InvalidKeyException(
                $"A {compositeKey.Algorithm.ProductName} key verifies only its own algorithm, not {named?.ProductName ?? algorithm.Algorithm.Id}.");
        if (algorithm.Parameters is not null)
            throw new InvalidKeyException(
                $"The {compositeKey.Algorithm.ProductName} algorithm identifier carries parameters; they must be absent.");
        return new CompositeVerifierFactory(compositeKey, algorithm);
    }

    /// <summary>
    /// BouncyCastle's verifier for every key that is not composite, with one difference: a
    /// signature it cannot process does not verify, where BouncyCastle's RSASSA-PSS verifier
    /// throws <see cref="DataLengthException"/> for a signature at or above the modulus.
    /// </summary>
    private sealed class TotalVerifierFactory(IVerifierFactory inner) : IVerifierFactory
    {
        public object AlgorithmDetails => inner.AlgorithmDetails;

        public IStreamCalculator<IVerifier> CreateCalculator() => new TotalCalculator(inner.CreateCalculator());
    }

    private sealed class TotalCalculator(IStreamCalculator<IVerifier> inner) : IStreamCalculator<IVerifier>
    {
        public Stream Stream => inner.Stream;

        public IVerifier GetResult() => new TotalVerifier(inner.GetResult());
    }

    private sealed class TotalVerifier(IVerifier inner) : IVerifier
    {
        public bool IsVerified(byte[] data)
        {
            try { return inner.IsVerified(data); }
            catch (CryptoException) { return false; }
        }

        public bool IsVerified(byte[] source, int off, int length)
        {
            try { return inner.IsVerified(source, off, length); }
            catch (CryptoException) { return false; }
        }
    }

    private sealed class CompositeVerifierFactory(CompositeMlDsaPublicKey publicKey, AlgorithmIdentifier algorithm) : IVerifierFactory
    {
        public object AlgorithmDetails => algorithm;

        public IStreamCalculator<IVerifier> CreateCalculator() => new Calculator(publicKey);
    }

    private sealed class Calculator(CompositeMlDsaPublicKey publicKey) : IStreamCalculator<IVerifier>
    {
        private readonly MemoryStream _buffer = new();

        public Stream Stream => _buffer;

        public IVerifier GetResult() => new Verifier(publicKey, _buffer.ToArray());
    }

    private sealed class Verifier(CompositeMlDsaPublicKey publicKey, byte[] message) : IVerifier
    {
        public bool IsVerified(byte[] data) => CompositeMlDsaSigner.Verify(publicKey, message, null, data);

        public bool IsVerified(byte[] source, int off, int length)
        {
            ArgumentNullException.ThrowIfNull(source);
            byte[] signature = new byte[length];
            Buffer.BlockCopy(source, off, signature, 0, length);
            return CompositeMlDsaSigner.Verify(publicKey, message, null, signature);
        }
    }
}
