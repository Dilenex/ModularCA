using System.Security.Cryptography;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Encodings;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace ModularCA.Tests.TestUtils;

/// <summary>
/// Writes a stored private key the way 0.2.0 and earlier wrote one under an RSA CA: the PKCS#8
/// under AES-256-GCM with a random content key, and that key wrapped with RSA-OAEP under the
/// CA's public key. The product no longer has code that writes this wrap, so the tests that
/// need a row from before keep the old write path here, and only here.
/// </summary>
internal static class LegacyStoredKeyWrap
{
    /// <summary>
    /// Wraps <paramref name="privateKey"/> under <paramref name="caPublicKey"/> with RSA-OAEP:
    /// SHA-256 for the hash and MGF1, as 0.2.x wrote it, or SHA-1 for both with
    /// <paramref name="sha1"/>, as the earliest builds did.
    /// </summary>
    public static (byte[] WrappedKey, byte[] Iv, byte[] Ciphertext) RsaOaep(AsymmetricKeyParameter caPublicKey, AsymmetricKeyParameter privateKey, bool sha1 = false)
    {
        var pkcs8 = KeyCodec.PrivateKeyInfoOf(privateKey).GetDerEncoded();
        var contentKey = RandomNumberGenerator.GetBytes(32);
        var iv = RandomNumberGenerator.GetBytes(12);

        var gcm = new GcmBlockCipher(new AesEngine());
        gcm.Init(true, new AeadParameters(new KeyParameter(contentKey), 128, iv));
        var ciphertext = new byte[gcm.GetOutputSize(pkcs8.Length)];
        var length = gcm.ProcessBytes(pkcs8, 0, pkcs8.Length, ciphertext, 0);
        gcm.DoFinal(ciphertext, length);

        var oaep = sha1
            ? new OaepEncoding(new RsaEngine())
            : new OaepEncoding(new RsaEngine(), new Sha256Digest(), new Sha256Digest(), null);
        oaep.Init(true, (RsaKeyParameters)caPublicKey);
        return (oaep.ProcessBlock(contentKey, 0, contentKey.Length), iv, ciphertext);
    }
}
