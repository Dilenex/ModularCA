using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace ModularCA.Shared.Signing.Kem;

/// <summary>
/// ML-KEM (FIPS 203), the module-lattice key-encapsulation mechanism: the one place the product
/// names its three parameter sets, generates a key pair and encapsulates or decapsulates. An
/// ML-KEM key establishes a shared secret and does nothing else: it does not sign, so it cannot
/// sign a PKCS#10 request, a CRL or a TLS handshake, and a certificate for it is an encryption
/// certificate (RFC 9935: keyEncipherment is its only key usage). Its object identifiers are
/// <c>2.16.840.1.101.3.4.4.1</c> to <c>.3</c>, with the parameters absent.
/// </summary>
public static class MlKem
{
    /// <summary>The family name, as the profile editor groups the three sets under it.</summary>
    public const string FamilyName = "ML-KEM";

    /// <summary>
    /// The three parameter sets, as the product names them, in the order the forms list them.
    /// Held equal to <c>shared/common/src/mlKem.ts</c> by <c>MlKemConsoleListTests</c>.
    /// </summary>
    public static readonly IReadOnlyList<string> Names = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

    /// <summary>The length of the shared secret every parameter set establishes, in bytes.</summary>
    public const int SharedSecretLength = 32;

    /// <summary>The length of a private key's seed (d || z), in bytes.</summary>
    public const int SeedLength = 64;

    private static readonly (string Name, MLKemParameters Parameters, string Oid)[] Sets =
    [
        ("ML-KEM-512", MLKemParameters.ml_kem_512, NistObjectIdentifiers.id_alg_ml_kem_512.Id),
        ("ML-KEM-768", MLKemParameters.ml_kem_768, NistObjectIdentifiers.id_alg_ml_kem_768.Id),
        ("ML-KEM-1024", MLKemParameters.ml_kem_1024, NistObjectIdentifiers.id_alg_ml_kem_1024.Id),
    ];

    /// <summary>Whether <paramref name="name"/> is one of <see cref="Names"/>, ignoring case and surrounding spaces.</summary>
    public static bool IsMlKem(string? name)
        => name is not null && Sets.Any(s => string.Equals(s.Name, name.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>The parameter set <paramref name="name"/> names.</summary>
    /// <exception cref="ArgumentException">The name is not one of <see cref="Names"/>.</exception>
    public static MLKemParameters ParametersOf(string name)
    {
        foreach (var set in Sets)
        {
            if (string.Equals(set.Name, name?.Trim(), StringComparison.OrdinalIgnoreCase))
                return set.Parameters;
        }
        throw new ArgumentException($"'{name}' is not an ML-KEM parameter set. Known: {string.Join(", ", Names)}.", nameof(name));
    }

    /// <summary>The object identifier of the parameter set <paramref name="name"/> names.</summary>
    /// <exception cref="ArgumentException">The name is not one of <see cref="Names"/>.</exception>
    public static string OidOf(string name)
        => Sets.First(s => ReferenceEquals(s.Parameters, ParametersOf(name))).Oid;

    /// <summary>The parameter set an object identifier names (<c>ML-KEM-768</c>), or null for any other identifier.</summary>
    public static string? NameOfOid(string? oid)
        => oid is null ? null : Sets.FirstOrDefault(s => s.Oid == oid).Name;

    /// <summary>The parameter set of a key, as <see cref="Names"/> spells it.</summary>
    public static string NameOf(MLKemKeyParameters key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return Sets.First(s => ReferenceEquals(s.Parameters.ParameterSet, key.Parameters.ParameterSet)).Name;
    }

    /// <summary>
    /// Generates a key pair of the parameter set <paramref name="name"/> names. The private key
    /// carries its seed and its expanded form.
    /// </summary>
    /// <param name="name">One of <see cref="Names"/>.</param>
    /// <param name="random">The randomness to draw the seed from; a fresh <see cref="SecureRandom"/> when null.</param>
    /// <exception cref="ArgumentException">The name is not one of <see cref="Names"/>.</exception>
    public static AsymmetricCipherKeyPair GenerateKeyPair(string name, SecureRandom? random = null)
    {
        var generator = new MLKemKeyPairGenerator();
        generator.Init(new MLKemKeyGenerationParameters(random ?? new SecureRandom(), ParametersOf(name)));
        return generator.GenerateKeyPair();
    }

    /// <summary>
    /// The private key whose 64-byte seed is <paramref name="seed"/>: FIPS 203
    /// ML-KEM.KeyGen_internal(d, z) with <c>d</c> the first 32 bytes and <c>z</c> the last 32.
    /// </summary>
    /// <exception cref="ArgumentException">The name is not a parameter set, or the seed is not 64 bytes.</exception>
    public static MLKemPrivateKeyParameters FromSeed(string name, byte[] seed)
        => MLKemPrivateKeyParameters.FromSeed(ParametersOf(name), seed, MLKemPrivateKeyParameters.Format.SeedAndEncoding);

    /// <summary>
    /// Encapsulates to <paramref name="publicKey"/>: the ciphertext to send and the 32-byte shared
    /// secret it carries. FIPS 203 ML-KEM.Encaps draws 32 random bytes <c>m</c> from
    /// <paramref name="random"/>.
    /// </summary>
    /// <param name="publicKey">The encapsulation key.</param>
    /// <param name="random">Where <c>m</c> comes from; a fresh <see cref="SecureRandom"/> when null.</param>
    public static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(MLKemPublicKeyParameters publicKey, SecureRandom? random = null)
    {
        ArgumentNullException.ThrowIfNull(publicKey);
        var encapsulator = new MLKemEncapsulator(publicKey.Parameters);
        encapsulator.Init(new ParametersWithRandom(publicKey, random ?? new SecureRandom()));
        var ciphertext = new byte[encapsulator.EncapsulationLength];
        var secret = new byte[encapsulator.SecretLength];
        encapsulator.Encapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
        return (ciphertext, secret);
    }

    /// <summary>
    /// Decapsulates <paramref name="ciphertext"/> with <paramref name="privateKey"/>: the 32-byte
    /// shared secret. A ciphertext that was changed gives a different secret, not an error (FIPS
    /// 203 implicit rejection); one of the wrong length is refused.
    /// </summary>
    /// <exception cref="ArgumentException">The ciphertext is not of the parameter set's length.</exception>
    public static byte[] Decapsulate(MLKemPrivateKeyParameters privateKey, byte[] ciphertext)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(ciphertext);
        var decapsulator = new MLKemDecapsulator(privateKey.Parameters);
        decapsulator.Init(privateKey);
        if (ciphertext.Length != decapsulator.EncapsulationLength)
            throw new ArgumentException(
                $"An {NameOf(privateKey)} ciphertext is {decapsulator.EncapsulationLength} bytes, not {ciphertext.Length}.", nameof(ciphertext));
        var secret = new byte[decapsulator.SecretLength];
        decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
        return secret;
    }
}
