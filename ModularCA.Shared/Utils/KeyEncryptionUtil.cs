using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using System.Security.Cryptography;
using ModularCA.Shared.Signing;

namespace ModularCA.Shared.Utils
{
    /// <summary>
    /// The wrap of a private key stored on a certificate or request row: the key's PKCS#8 under
    /// AES-256-GCM with a random content key, and the content key wrapped. This version writes
    /// one wrap of the content key, the passphrase-derived one
    /// (<see cref="Entities.StoredKeyWrap.Passphrase"/>), whatever the type of the wrapping CA
    /// key. The RSA-OAEP wrap that 0.2.0 and earlier wrote under an RSA CA key can only be read
    /// and moved off (<see cref="DecryptRsaWrappedPrivateKey"/>, <see cref="RewrapRsaWrappedKey"/>);
    /// nothing here produces one.
    /// </summary>
    /// <remarks>
    /// An RSA-OAEP wrap opens with the CA's private key alone, which an adversary able to break
    /// RSA has from the CA's certificate. The passphrase-derived wrap needs the keystore's
    /// secondary passphrase, which is in no database. Which of the two a row holds is said by
    /// the row, never tried: no method here falls back from one to the other.
    /// </remarks>
    public static class KeyEncryptionUtil
    {
        private const int SaltLength = 32;
        private const int NonceLength = 12;
        private const int ContentKeyLength = 32;
        private const int TagLength = 16;

        /// <summary>
        /// The length of a passphrase-derived wrap of the content key: the HKDF salt, the nonce,
        /// and the content key with its tag. A blob of any other length is not one.
        /// </summary>
        public const int PassphraseWrapLength = SaltLength + NonceLength + ContentKeyLength + TagLength;

        /// <summary>
        /// Encrypts a private key under a fresh AES-256-GCM content key and wraps that key on the
        /// passphrase-derived path: AES-256-GCM under
        /// HKDF-SHA256(ikm: <paramref name="passphrase"/>, salt: random, info: the DER of
        /// <paramref name="publicKey"/>), laid out as salt, nonce, ciphertext and tag. The
        /// wrapping key's type makes no difference; an RSA key gets the same wrap as any other.
        /// </summary>
        /// <param name="publicKey">The wrapping CA's public key, which the wrap is bound to.</param>
        /// <param name="privateKey">The private key to encrypt.</param>
        /// <param name="passphrase">The keystore's secondary passphrase. Required.</param>
        /// <exception cref="ArgumentException">The passphrase is null or empty.</exception>
        public static (byte[] aesKeyEncrypted, byte[] iv, byte[] encryptedPrivateKey) EncryptPrivateKey(
            AsymmetricKeyParameter publicKey,
            AsymmetricKeyParameter privateKey,
            byte[] passphrase)
        {
            ArgumentNullException.ThrowIfNull(publicKey);
            ArgumentNullException.ThrowIfNull(privateKey);
            RequirePassphrase(passphrase);

            var privateKeyDer = KeyCodec.PrivateKeyInfoOf(privateKey).GetDerEncoded();
            var aesKey = RandomNumberGenerator.GetBytes(ContentKeyLength);
            try
            {
                var iv = RandomNumberGenerator.GetBytes(NonceLength);
                var gcm = new GcmBlockCipher(new AesEngine());
                gcm.Init(true, new AeadParameters(new KeyParameter(aesKey), TagLength * 8, iv));
                var output = new byte[gcm.GetOutputSize(privateKeyDer.Length)];
                var len = gcm.ProcessBytes(privateKeyDer, 0, privateKeyDer.Length, output, 0);
                gcm.DoFinal(output, len);

                return (WrapContentKey(aesKey, publicKey, passphrase), iv, output);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
                CryptographicOperations.ZeroMemory(privateKeyDer);
            }
        }

        /// <summary>
        /// Decrypts a private key whose content key is wrapped on the passphrase-derived path
        /// (<see cref="Entities.StoredKeyWrap.Passphrase"/>, and every wrap an earlier version
        /// made under a wrapping key that is not RSA). The wrapping CA's private key takes no
        /// part. A blob that is not such a wrap, a wrong passphrase and a wrong wrapping key all
        /// throw; none is retried as RSA-OAEP.
        /// </summary>
        /// <param name="encryptedAesKey">The wrapped content key: salt, nonce, ciphertext and tag.</param>
        /// <param name="iv">The AES-GCM nonce of the private key ciphertext.</param>
        /// <param name="encryptedPrivateKey">The AES-GCM encrypted PKCS#8.</param>
        /// <param name="wrappingKey">The wrapping CA's public key, or its private key, whose public half is then taken.</param>
        /// <param name="passphrase">The keystore's secondary passphrase. Required.</param>
        /// <exception cref="ArgumentException">The passphrase is null or empty.</exception>
        /// <exception cref="InvalidCipherTextException">The blob is not a passphrase-derived wrap, or it does not open.</exception>
        public static AsymmetricKeyParameter DecryptPrivateKey(
            byte[] encryptedAesKey,
            byte[] iv,
            byte[] encryptedPrivateKey,
            AsymmetricKeyParameter wrappingKey,
            byte[] passphrase)
        {
            ArgumentNullException.ThrowIfNull(wrappingKey);
            var aesKey = UnwrapContentKey(encryptedAesKey, PublicHalf(wrappingKey), passphrase);
            try
            {
                return OpenContent(aesKey, iv, encryptedPrivateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
            }
        }

        /// <summary>
        /// The legacy read path: decrypts a private key whose content key 0.2.0 or earlier
        /// wrapped with RSA-OAEP under an RSA CA's public key. Kept for rows the start-time
        /// re-wrap has not moved yet and for rows a restore of an old backup brings back;
        /// nothing writes this wrap any more. OAEP with SHA-256 is tried first and OAEP with
        /// SHA-1, which the earliest builds wrote, second: both are this one wrap, under the one
        /// key the caller names.
        /// </summary>
        /// <param name="encryptedAesKey">The RSA-OAEP ciphertext of the content key.</param>
        /// <param name="iv">The AES-GCM nonce of the private key ciphertext.</param>
        /// <param name="encryptedPrivateKey">The AES-GCM encrypted PKCS#8.</param>
        /// <param name="rsaPrivateKey">The wrapping CA's RSA private key.</param>
        /// <exception cref="ArgumentException"><paramref name="rsaPrivateKey"/> is not an RSA private key.</exception>
        /// <exception cref="InvalidCipherTextException">The blob does not open under the key.</exception>
        public static AsymmetricKeyParameter DecryptRsaWrappedPrivateKey(
            byte[] encryptedAesKey,
            byte[] iv,
            byte[] encryptedPrivateKey,
            AsymmetricKeyParameter rsaPrivateKey)
        {
            var aesKey = UnwrapRsaContentKey(encryptedAesKey, rsaPrivateKey);
            try
            {
                return OpenContent(aesKey, iv, encryptedPrivateKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
            }
        }

        /// <summary>
        /// Moves a content key off the legacy RSA-OAEP wrap: opens it with the CA's RSA private
        /// key and wraps the same content key on the passphrase-derived path, bound to
        /// <paramref name="wrappingPublicKey"/>. The private key ciphertext and its nonce are not
        /// touched, so the stored key is the same bytes before and after. Returns the new wrap;
        /// the caller verifies it and replaces the old one.
        /// </summary>
        /// <param name="rsaWrappedAesKey">The RSA-OAEP ciphertext of the content key.</param>
        /// <param name="rsaPrivateKey">The wrapping CA's RSA private key.</param>
        /// <param name="wrappingPublicKey">The wrapping CA's public key, which the new wrap is bound to.</param>
        /// <param name="passphrase">The keystore's secondary passphrase. Required.</param>
        /// <exception cref="ArgumentException">The passphrase is null or empty, or the key is not an RSA private key.</exception>
        /// <exception cref="InvalidCipherTextException">The blob does not open under the key.</exception>
        public static byte[] RewrapRsaWrappedKey(
            byte[] rsaWrappedAesKey,
            AsymmetricKeyParameter rsaPrivateKey,
            AsymmetricKeyParameter wrappingPublicKey,
            byte[] passphrase)
        {
            ArgumentNullException.ThrowIfNull(wrappingPublicKey);
            RequirePassphrase(passphrase);
            var aesKey = UnwrapRsaContentKey(rsaWrappedAesKey, rsaPrivateKey);
            try
            {
                return WrapContentKey(aesKey, PublicHalf(wrappingPublicKey), passphrase);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(aesKey);
            }
        }

        private static void RequirePassphrase(byte[] passphrase)
        {
            if (passphrase == null || passphrase.Length == 0)
                throw new ArgumentException("The key-wrapping passphrase is required.", nameof(passphrase));
        }

        private static AsymmetricKeyParameter PublicHalf(AsymmetricKeyParameter key)
            => key.IsPrivate ? KeyEncryptionHelper.GetPublicFromPrivate(key) : key;

        /// <summary>
        /// HKDF-SHA256 over the passphrase with the blob's salt and the wrapping public key's DER
        /// as info, which binds the wrap to that CA.
        /// </summary>
        private static byte[] DeriveWrapKey(byte[] passphrase, byte[] salt, AsymmetricKeyParameter wrappingPublicKey)
            => HKDF.DeriveKey(HashAlgorithmName.SHA256, passphrase, ContentKeyLength, salt,
                KeyCodec.SubjectPublicKeyInfoOf(wrappingPublicKey).GetDerEncoded());

        private static byte[] WrapContentKey(byte[] aesKey, AsymmetricKeyParameter wrappingPublicKey, byte[] passphrase)
        {
            var salt = RandomNumberGenerator.GetBytes(SaltLength);
            var nonce = RandomNumberGenerator.GetBytes(NonceLength);
            var wrapKey = DeriveWrapKey(passphrase, salt, wrappingPublicKey);
            try
            {
                var gcm = new GcmBlockCipher(new AesEngine());
                gcm.Init(true, new AeadParameters(new KeyParameter(wrapKey), TagLength * 8, nonce));
                var wrapped = new byte[gcm.GetOutputSize(aesKey.Length)];
                var len = gcm.ProcessBytes(aesKey, 0, aesKey.Length, wrapped, 0);
                gcm.DoFinal(wrapped, len);

                var blob = new byte[PassphraseWrapLength];
                salt.CopyTo(blob, 0);
                nonce.CopyTo(blob, SaltLength);
                wrapped.CopyTo(blob, SaltLength + NonceLength);
                return blob;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrapKey);
            }
        }

        private static byte[] UnwrapContentKey(byte[] blob, AsymmetricKeyParameter wrappingPublicKey, byte[] passphrase)
        {
            ArgumentNullException.ThrowIfNull(blob);
            RequirePassphrase(passphrase);
            if (blob.Length != PassphraseWrapLength)
                throw new InvalidCipherTextException("The wrapped key is not a passphrase-derived wrap.");

            var wrapKey = DeriveWrapKey(passphrase, blob[..SaltLength], wrappingPublicKey);
            try
            {
                var gcm = new GcmBlockCipher(new AesEngine());
                gcm.Init(false, new AeadParameters(new KeyParameter(wrapKey), TagLength * 8, blob[SaltLength..(SaltLength + NonceLength)]));
                var aesKey = new byte[ContentKeyLength];
                var len = gcm.ProcessBytes(blob, SaltLength + NonceLength, ContentKeyLength + TagLength, aesKey, 0);
                gcm.DoFinal(aesKey, len);
                return aesKey;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(wrapKey);
            }
        }

        private static byte[] UnwrapRsaContentKey(byte[] blob, AsymmetricKeyParameter rsaPrivateKey)
        {
            ArgumentNullException.ThrowIfNull(blob);
            if (rsaPrivateKey is not RsaKeyParameters { IsPrivate: true })
                throw new ArgumentException("An RSA-OAEP wrap opens only with an RSA private key.", nameof(rsaPrivateKey));

            byte[] aesKey;
            try
            {
                var rsa = new OaepEncoding(new RsaEngine(), new Sha256Digest(), new Sha256Digest(), null);
                rsa.Init(false, rsaPrivateKey);
                aesKey = rsa.ProcessBlock(blob, 0, blob.Length);
            }
            catch
            {
                try
                {
                    var rsaLegacy = new OaepEncoding(new RsaEngine());
                    rsaLegacy.Init(false, rsaPrivateKey);
                    aesKey = rsaLegacy.ProcessBlock(blob, 0, blob.Length);
                }
                catch (Exception ex) when (ex is not InvalidCipherTextException)
                {
                    throw new InvalidCipherTextException("The RSA-OAEP wrap does not open under the key.");
                }
            }
            if (aesKey.Length != ContentKeyLength)
            {
                CryptographicOperations.ZeroMemory(aesKey);
                throw new InvalidCipherTextException("The RSA-OAEP wrap does not hold a content key.");
            }
            return aesKey;
        }

        private static AsymmetricKeyParameter OpenContent(byte[] aesKey, byte[] iv, byte[] encryptedPrivateKey)
        {
            ArgumentNullException.ThrowIfNull(iv);
            ArgumentNullException.ThrowIfNull(encryptedPrivateKey);
            var gcm = new GcmBlockCipher(new AesEngine());
            gcm.Init(false, new AeadParameters(new KeyParameter(aesKey), TagLength * 8, iv));
            var output = new byte[gcm.GetOutputSize(encryptedPrivateKey.Length)];
            try
            {
                var len = gcm.ProcessBytes(encryptedPrivateKey, 0, encryptedPrivateKey.Length, output, 0);
                gcm.DoFinal(output, len);
                return KeyCodec.PrivateKey(output);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(output);
            }
        }
    }

    /// <summary>
    /// Helper to derive a public key from a private key for various algorithm types.
    /// </summary>
    internal static class KeyEncryptionHelper
    {
        /// <summary>
        /// Extracts the public key from a private key parameter across RSA, EC, EdDSA, and PQC key types.
        /// </summary>
        internal static AsymmetricKeyParameter GetPublicFromPrivate(AsymmetricKeyParameter privateKey)
        {
            return privateKey switch
            {
                RsaPrivateCrtKeyParameters rsa => new RsaKeyParameters(false, rsa.Modulus, rsa.PublicExponent),
                ECPrivateKeyParameters ec => new ECPublicKeyParameters(ec.AlgorithmName, ec.Parameters.G.Multiply(ec.D), ec.Parameters),
                Ed25519PrivateKeyParameters ed25519 => ed25519.GeneratePublicKey(),
                Ed448PrivateKeyParameters ed448 => ed448.GeneratePublicKey(),
                MLDsaPrivateKeyParameters mlDsa => mlDsa.GetPublicKey(),
                SlhDsaPrivateKeyParameters slhDsa => slhDsa.GetPublicKey(),
                _ => throw new NotSupportedException($"Unsupported key type: {privateKey.GetType().Name}")
            };
        }
    }
}
