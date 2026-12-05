using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Security;

namespace ModularCA.Shared.Signing;

/// <summary>
/// BouncyCastle <see cref="ISignatureFactory"/> over a private key the caller holds in memory:
/// a key just generated for a subject, or a CA key during setup, before the signer has it.
/// Replaces <see cref="Asn1SignatureFactory"/>, which does not know a Composite ML-DSA key
/// (RFC 10073). A composite key signs whole, both halves, with the empty context that X.509
/// uses, and under its own algorithm only; every other key is handed to
/// <see cref="Asn1SignatureFactory"/> with the name as given. A key the signer holds signs
/// through <see cref="SigningServiceSignatureFactory"/> instead.
/// </summary>
public sealed class PrivateKeySignatureFactory : ISignatureFactory
{
    private readonly CompositeMlDsaPrivateKey? _composite;
    private readonly ISignatureFactory? _other;
    private readonly AlgorithmIdentifier _algorithmIdentifier;

    /// <summary>
    /// Creates a factory that signs with <paramref name="privateKey"/> under
    /// <paramref name="algorithm"/>.
    /// </summary>
    /// <exception cref="InvalidKeyException">
    /// The key is composite and the algorithm is not its own, or the algorithm is composite and the
    /// key is not; or the key is an ML-KEM key, which does not sign.
    /// </exception>
    public PrivateKeySignatureFactory(SignatureAlgorithm algorithm, AsymmetricKeyParameter privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        if (!privateKey.IsPrivate)
            throw new ArgumentException("A signature is made with a private key.", nameof(privateKey));
        if (KeyAlgorithmPolicy.IsKeyEstablishmentOnly(privateKey))
            throw new InvalidKeyException(KeyAlgorithmPolicy.CannotSignText(KeyAlgorithmPolicy.DetectKeyAlgorithm(privateKey)));

        CompositeMlDsaAlgorithm? named = CompositeMlDsaAlgorithm.FindByName(algorithm.Name);
        if (privateKey is CompositeMlDsaPrivateKey composite)
        {
            if (!ReferenceEquals(named, composite.Algorithm))
                throw new InvalidKeyException(
                    $"A {composite.Algorithm.ProductName} key signs with its own algorithm only, not {algorithm.Name}.");
            _composite = composite;
            _algorithmIdentifier = algorithm.ToAlgorithmIdentifier();
            return;
        }
        if (named is not null)
            throw new InvalidKeyException($"{named.ProductName} is signed only by a key of that algorithm.");

        _other = new Asn1SignatureFactory(algorithm.Name, privateKey, new SecureRandom());
        _algorithmIdentifier = (AlgorithmIdentifier)_other.AlgorithmDetails;
    }

    /// <summary>
    /// A factory that signs with <paramref name="privateKey"/> under the algorithm a key of its
    /// type signs with (<see cref="KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey"/>).
    /// </summary>
    public static PrivateKeySignatureFactory ForKey(AsymmetricKeyParameter privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        return new PrivateKeySignatureFactory(
            SignatureAlgorithm.FromName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(privateKey)), privateKey);
    }

    /// <summary>The <see cref="AlgorithmIdentifier"/> the generator writes into the signed structure.</summary>
    public object AlgorithmDetails => _algorithmIdentifier;

    /// <summary>Creates a calculator that takes the to-be-signed bytes and signs them on <c>GetResult</c>.</summary>
    public IStreamCalculator<IBlockResult> CreateCalculator()
        => _composite is not null ? new CompositeCalculator(_composite) : _other!.CreateCalculator();

    private sealed class CompositeCalculator(CompositeMlDsaPrivateKey privateKey) : IStreamCalculator<IBlockResult>
    {
        private readonly MemoryStream _buffer = new();

        public Stream Stream => _buffer;

        public IBlockResult GetResult() => new SimpleBlockResult(CompositeMlDsaSigner.Sign(privateKey, _buffer.ToArray(), null));
    }
}
