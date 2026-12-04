using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// The wrap of a stored private key in <see cref="KeyEncryptionUtil"/>: nothing writes an
/// RSA-OAEP wrap any more, the RSA-OAEP wrap an early version wrote is still read and can be
/// moved to the passphrase-derived wrap, and neither wrap is ever tried as the other.
/// </summary>
public class StoredKeyWrapTests
{
    private static readonly byte[] Passphrase = "test-secondary-passphrase"u8.ToArray();

    private static readonly AsymmetricCipherKeyPair RsaCa = KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048");
    private static readonly AsymmetricCipherKeyPair OtherRsaCa = KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048");
    private static readonly AsymmetricCipherKeyPair Subject = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");

    private static byte[] Pkcs8(AsymmetricKeyParameter key) => KeyCodec.PrivateKeyInfoOf(key).GetDerEncoded();

    /// <summary>
    /// Under an RSA wrapping key the wrap is the passphrase-derived one: 32 bytes of salt, a
    /// 12-byte nonce and the 32-byte content key with its tag, not an RSA ciphertext of the
    /// modulus' length. The CA private key alone does not open it; the passphrase does.
    /// </summary>
    [Fact]
    public void A_key_wrapped_under_an_rsa_ca_key_is_wrapped_from_the_passphrase_and_not_with_rsa_oaep()
    {
        var wrap = KeyEncryptionUtil.EncryptPrivateKey(RsaCa.Public, Subject.Private, Passphrase);

        Assert.Equal(92, KeyEncryptionUtil.PassphraseWrapLength);
        Assert.Equal(KeyEncryptionUtil.PassphraseWrapLength, wrap.aesKeyEncrypted.Length);
        Assert.NotEqual(((RsaKeyParameters)RsaCa.Public).Modulus.BitLength / 8, wrap.aesKeyEncrypted.Length);
        Assert.Equal(12, wrap.iv.Length);

        Assert.ThrowsAny<InvalidCipherTextException>(() => KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(
            wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, RsaCa.Private));
        Assert.Equal(Pkcs8(Subject.Private), Pkcs8(KeyEncryptionUtil.DecryptPrivateKey(
            wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, RsaCa.Public, Passphrase)));
        // The private half of the wrapping key serves only to name its public half.
        Assert.Equal(Pkcs8(Subject.Private), Pkcs8(KeyEncryptionUtil.DecryptPrivateKey(
            wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, RsaCa.Private, Passphrase)));
    }

    [Fact]
    public void A_wrap_is_made_and_opened_only_with_a_passphrase_whatever_the_wrapping_key()
    {
        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.EncryptPrivateKey(RsaCa.Public, Subject.Private, []));
        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.EncryptPrivateKey(RsaCa.Public, Subject.Private, null!));

        var wrap = KeyEncryptionUtil.EncryptPrivateKey(RsaCa.Public, Subject.Private, Passphrase);
        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.DecryptPrivateKey(wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, RsaCa.Public, []));
        Assert.ThrowsAny<InvalidCipherTextException>(() => KeyEncryptionUtil.DecryptPrivateKey(
            wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, RsaCa.Public, "another passphrase"u8.ToArray()));
        // The wrap is bound to the CA it was made for.
        Assert.ThrowsAny<InvalidCipherTextException>(() => KeyEncryptionUtil.DecryptPrivateKey(
            wrap.aesKeyEncrypted, wrap.iv, wrap.encryptedPrivateKey, OtherRsaCa.Public, Passphrase));
    }

    /// <summary>
    /// The legacy read path opens what 0.2.x wrote (OAEP with SHA-256) and what the earliest
    /// builds wrote (OAEP with SHA-1), and the move to the passphrase-derived wrap keeps the
    /// private key ciphertext: the same ciphertext opens to the same key under the new wrap.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void An_rsa_oaep_wrap_is_read_and_moved_to_the_passphrase_derived_wrap(bool sha1)
    {
        var legacy = LegacyStoredKeyWrap.RsaOaep(RsaCa.Public, Subject.Private, sha1);
        Assert.Equal(256, legacy.WrappedKey.Length);
        Assert.Equal(Pkcs8(Subject.Private), Pkcs8(KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(legacy.WrappedKey, legacy.Iv, legacy.Ciphertext, RsaCa.Private)));

        var moved = KeyEncryptionUtil.RewrapRsaWrappedKey(legacy.WrappedKey, RsaCa.Private, RsaCa.Public, Passphrase);

        Assert.Equal(KeyEncryptionUtil.PassphraseWrapLength, moved.Length);
        Assert.Equal(Pkcs8(Subject.Private), Pkcs8(KeyEncryptionUtil.DecryptPrivateKey(moved, legacy.Iv, legacy.Ciphertext, RsaCa.Public, Passphrase)));
        Assert.ThrowsAny<InvalidCipherTextException>(() => KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(moved, legacy.Iv, legacy.Ciphertext, RsaCa.Private));
        Assert.ThrowsAny<InvalidCipherTextException>(() => KeyEncryptionUtil.DecryptPrivateKey(
            moved, legacy.Iv, legacy.Ciphertext, RsaCa.Public, "another passphrase"u8.ToArray()));
    }

    [Fact]
    public void Neither_wrap_is_tried_as_the_other()
    {
        var legacy = LegacyStoredKeyWrap.RsaOaep(RsaCa.Public, Subject.Private);

        // An RSA-OAEP blob offered as a passphrase-derived wrap is refused by its shape, before any key is derived.
        var ex = Assert.Throws<InvalidCipherTextException>(() => KeyEncryptionUtil.DecryptPrivateKey(
            legacy.WrappedKey, legacy.Iv, legacy.Ciphertext, RsaCa.Private, Passphrase));
        Assert.Contains("not a passphrase-derived wrap", ex.Message);

        // The legacy path takes an RSA private key and nothing else, and moves nothing without a passphrase.
        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(legacy.WrappedKey, legacy.Iv, legacy.Ciphertext, RsaCa.Public));
        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(legacy.WrappedKey, legacy.Iv, legacy.Ciphertext, Subject.Private));
        Assert.Throws<ArgumentException>(() => KeyEncryptionUtil.RewrapRsaWrappedKey(legacy.WrappedKey, RsaCa.Private, RsaCa.Public, []));
        Assert.ThrowsAny<InvalidCipherTextException>(() => KeyEncryptionUtil.RewrapRsaWrappedKey(legacy.WrappedKey, OtherRsaCa.Private, OtherRsaCa.Public, Passphrase));
    }
}
