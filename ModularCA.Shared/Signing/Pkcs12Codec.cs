using System.Security.Cryptography;
using System.Text;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Signing;

/// <summary>What a PKCS#12 file holds, as <see cref="Pkcs12Codec.Read"/> returns it.</summary>
/// <param name="PrivateKey">The private key.</param>
/// <param name="Chain">The key's certificate first, then the other certificates of the file.</param>
/// <param name="Alias">The friendly name the key was stored under, when the file gives one.</param>
public sealed record Pkcs12Contents(AsymmetricKeyParameter PrivateKey, IReadOnlyList<X509Certificate> Chain, string? Alias);

/// <summary>
/// The one place a private key and its certificates are written as a PKCS#12 file (RFC 7292)
/// and read back. BouncyCastle's <see cref="Pkcs12Store"/> encodes and decodes the key through
/// its own key factories, which refuse a Composite ML-DSA key (RFC 10073), and protects the
/// file with 3DES, 40-bit RC2 and a SHA-1 MAC. A post-quantum key (ML-DSA, SLH-DSA, ML-KEM or
/// Composite ML-DSA) is written and read here in a modern form; a classical key is handed to
/// <see cref="Pkcs12Store"/> exactly as the product has always written it, for the clients
/// that read nothing newer.
/// <para>
/// A post-quantum key's file is protected with PBES2 (RFC 8018): PBKDF2 with HMAC-SHA-256 and
/// AES-256-CBC, for the key bag and for the certificate bags, and its integrity with an
/// HMAC-SHA-256 MAC whose key comes from the PKCS#12 key derivation with SHA-256. The key is
/// one <c>pkcs8ShroudedKeyBag</c> holding its <c>OneAsymmetricKey</c>
/// (<see cref="KeyCodec.PrivateKeyInfoOf"/>), so the two halves of a composite key travel
/// together. A reader that does not know the key's object identifier can still check the MAC
/// and list the bags. An ML-KEM key that has its seed is written in the seed form of RFC 9935
/// section 6, which that RFC recommends; one without is written in its expanded form.
/// </para>
/// </summary>
public static class Pkcs12Codec
{
    /// <summary>
    /// The iteration count of each key derivation in a post-quantum key's file: the two PBKDF2
    /// runs and the MAC. Each stays under the 300,000 a .NET loader accepts by default.
    /// </summary>
    public const int Iterations = 200_000;

    /// <summary>The largest iteration count <see cref="Read"/> runs, so a crafted file cannot hold a thread for minutes.</summary>
    private const int MaxIterations = 5_000_000;

    private const int SaltLength = 16;
    private const int AesKeyLength = 32;
    private const int AesBlockLength = 16;
    private const int MacLength = 32;

    /// <summary>
    /// Writes <paramref name="privateKey"/> and <paramref name="chain"/> as a PKCS#12 file
    /// under <paramref name="password"/>. Replaces a <see cref="Pkcs12StoreBuilder"/> at the
    /// call site. An ML-DSA, SLH-DSA, ML-KEM or Composite ML-DSA key is written in the form the
    /// type describes; any other key by <see cref="Pkcs12Store"/> with its defaults, as before.
    /// </summary>
    /// <param name="alias">The friendly name of the key and its certificate.</param>
    /// <param name="privateKey">The private key.</param>
    /// <param name="chain">The key's certificate first, then its issuers.</param>
    /// <param name="password">The password that protects the file.</param>
    /// <exception cref="ArgumentException">
    /// There is no certificate; or, for a post-quantum key, the password is empty or the first
    /// certificate does not certify the key.
    /// </exception>
    public static byte[] Write(string alias, AsymmetricKeyParameter privateKey, IReadOnlyList<X509Certificate> chain, string password)
    {
        ArgumentNullException.ThrowIfNull(alias);
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(password);
        if (!privateKey.IsPrivate)
            throw new ArgumentException("A PKCS#12 file is written for a private key.", nameof(privateKey));
        if (chain.Count == 0)
            throw new ArgumentException("A PKCS#12 file carries the key's certificate.", nameof(chain));

        if (privateKey is CompositeMlDsaPrivateKey or MLDsaPrivateKeyParameters or SlhDsaPrivateKeyParameters or MLKemPrivateKeyParameters)
            return WritePostQuantum(alias, privateKey, chain, password);

        var store = new Pkcs12StoreBuilder().Build();
        store.SetKeyEntry(alias, new AsymmetricKeyEntry(privateKey), chain.Select(c => new X509CertificateEntry(c)).ToArray());
        using var stream = new MemoryStream();
        store.Save(stream, password.ToCharArray(), new SecureRandom());
        return stream.ToArray();
    }

    /// <summary>
    /// Reads the private key and the certificates of a PKCS#12 file. A file whose MAC is
    /// HMAC-SHA-256 is read here, and its key decoded by <see cref="KeyCodec.PrivateKey(byte[])"/>,
    /// so a composite key reads; it must be protected as <see cref="Write"/> protects a
    /// post-quantum key's file. Any other file is read by <see cref="Pkcs12Store"/>.
    /// </summary>
    /// <exception cref="IOException">
    /// The password is wrong, the file was changed after it was written, it is not a PKCS#12
    /// file, it holds no private key or more than one, or it is protected in a way this reader
    /// does not read.
    /// </exception>
    public static Pkcs12Contents Read(byte[] pkcs12, string password)
    {
        ArgumentNullException.ThrowIfNull(pkcs12);
        ArgumentNullException.ThrowIfNull(password);

        Pfx pfx = Parsed(() => Pfx.GetInstance(Asn1Object.FromByteArray(pkcs12)));
        MacData? macData = pfx.MacData;
        if (macData is not null && NistObjectIdentifiers.IdSha256.Equals(macData.Mac.DigestAlgorithm.Algorithm))
            return ReadWithSha256Mac(pfx, macData, password);

        var store = new Pkcs12StoreBuilder().Build();
        try
        {
            store.Load(new MemoryStream(pkcs12), password.ToCharArray());
        }
        catch (Exception ex) when (ex is not IOException)
        {
            throw new IOException("The PKCS#12 file could not be read: " + ex.Message, ex);
        }
        var aliases = store.Aliases.Where(store.IsKeyEntry).ToList();
        if (aliases.Count != 1)
            throw new IOException($"The PKCS#12 file holds {aliases.Count} private keys; one is expected.");
        return new Pkcs12Contents(
            store.GetKey(aliases[0]).Key,
            (store.GetCertificateChain(aliases[0]) ?? []).Select(entry => entry.Certificate).ToList(),
            aliases[0]);
    }

    private static byte[] WritePostQuantum(string alias, AsymmetricKeyParameter privateKey, IReadOnlyList<X509Certificate> chain, string password)
    {
        if (password.Length == 0)
            throw new ArgumentException("A post-quantum key is not written under an empty password.", nameof(password));
        AsymmetricKeyParameter publicKey = privateKey switch
        {
            CompositeMlDsaPrivateKey composite => composite.PublicKey,
            MLDsaPrivateKeyParameters mlDsa => mlDsa.GetPublicKey(),
            SlhDsaPrivateKeyParameters slhDsa => slhDsa.GetPublicKey(),
            MLKemPrivateKeyParameters mlKem => mlKem.GetPublicKey(),
            _ => throw new ArgumentException("The key is not a post-quantum key.", nameof(privateKey)),
        };
        if (privateKey is MLKemPrivateKeyParameters { PreferredFormat: MLKemPrivateKeyParameters.Format.SeedAndEncoding } withSeed)
            privateKey = withSeed.WithPreferredFormat(MLKemPrivateKeyParameters.Format.SeedOnly);
        if (!KeyCodec.SubjectPublicKeyInfoOf(publicKey).GetDerEncoded().AsSpan().SequenceEqual(
                chain[0].CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded()))
            throw new ArgumentException("The first certificate does not certify the private key.", nameof(chain));

        // Ties the key bag to its certificate bag; any octets do, and this needs no SHA-1.
        byte[] localKeyId = SHA256.HashData(chain[0].GetEncoded());
        var keyAttributes = new DerSet(
            new DerSequence(PkcsObjectIdentifiers.Pkcs9AtFriendlyName, new DerSet(new DerBmpString(alias))),
            new DerSequence(PkcsObjectIdentifiers.Pkcs9AtLocalKeyID, new DerSet(new DerOctetString(localKeyId))));

        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            EncryptedPrivateKeyInfo shroudedKey;
            byte[] pkcs8 = KeyCodec.PrivateKeyInfoOf(privateKey).GetDerEncoded();
            try
            {
                var (algorithm, ciphertext) = Encrypt(passwordBytes, pkcs8);
                shroudedKey = new EncryptedPrivateKeyInfo(algorithm, ciphertext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }
            var keyBags = new DerSequence(new SafeBag(PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag, shroudedKey.ToAsn1Object(), keyAttributes));

            var certificateBags = new Asn1EncodableVector();
            for (int i = 0; i < chain.Count; i++)
            {
                Asn1Object bag = new CertBag(PkcsObjectIdentifiers.X509Certificate, new DerOctetString(chain[i].GetEncoded())).ToAsn1Object();
                certificateBags.Add(i == 0
                    ? new SafeBag(PkcsObjectIdentifiers.CertBag, bag, keyAttributes)
                    : new SafeBag(PkcsObjectIdentifiers.CertBag, bag));
            }
            var (certificateAlgorithm, certificateCiphertext) = Encrypt(passwordBytes, new DerSequence(certificateBags).GetDerEncoded());
            var encryptedCertificates = new EncryptedData(PkcsObjectIdentifiers.Data, certificateAlgorithm, new DerOctetString(certificateCiphertext));

            byte[] authenticatedSafe = new DerSequence(
                new ContentInfo(PkcsObjectIdentifiers.Data, new DerOctetString(keyBags.GetDerEncoded())),
                new ContentInfo(PkcsObjectIdentifiers.EncryptedData, encryptedCertificates)).GetDerEncoded();

            byte[] macSalt = RandomNumberGenerator.GetBytes(SaltLength);
            var macData = new MacData(
                new DigestInfo(new AlgorithmIdentifier(NistObjectIdentifiers.IdSha256, DerNull.Instance), Mac(password, macSalt, Iterations, authenticatedSafe)),
                macSalt,
                Iterations);
            return new Pfx(new ContentInfo(PkcsObjectIdentifiers.Data, new DerOctetString(authenticatedSafe)), macData).GetDerEncoded();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static Pkcs12Contents ReadWithSha256Mac(Pfx pfx, MacData macData, string password)
    {
        if (!PkcsObjectIdentifiers.Data.Equals(pfx.AuthSafe.ContentType))
            throw new IOException("The PKCS#12 file is not protected by a password; only a password-protected file is read.");
        byte[] authenticatedSafe = Parsed(() => Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets());

        // The MAC covers every bag, encrypted or not, so nothing below runs on bytes that were changed.
        byte[] expected = Mac(password, macData.GetSalt(), IterationsOf(macData.IterationCount), authenticatedSafe);
        if (!CryptographicOperations.FixedTimeEquals(expected, macData.Mac.Digest.GetOctets()))
            throw new IOException("The PKCS#12 MAC does not verify: the password is wrong or the file was changed.");

        AsymmetricKeyParameter? privateKey = null;
        string? alias = null;
        byte[]? keyId = null;
        var certificates = new List<(X509Certificate Certificate, byte[]? KeyId)>();
        byte[] passwordBytes = Encoding.UTF8.GetBytes(password);
        try
        {
            foreach (ContentInfo content in Parsed(() => AuthenticatedSafe.GetInstance(Asn1Object.FromByteArray(authenticatedSafe)).GetContentInfo()))
            {
                byte[] safeContents;
                if (PkcsObjectIdentifiers.Data.Equals(content.ContentType))
                {
                    safeContents = Parsed(() => Asn1OctetString.GetInstance(content.Content).GetOctets());
                }
                else if (PkcsObjectIdentifiers.EncryptedData.Equals(content.ContentType))
                {
                    EncryptedData encrypted = Parsed(() => EncryptedData.GetInstance(content.Content));
                    safeContents = Decrypt(encrypted.EncryptionAlgorithm, passwordBytes, encrypted.Content.GetOctets());
                }
                else
                {
                    throw new IOException($"The PKCS#12 file holds content of type {content.ContentType.Id}, which is not read.");
                }

                foreach (Asn1Encodable element in Parsed(() => Asn1Sequence.GetInstance(Asn1Object.FromByteArray(safeContents))))
                {
                    SafeBag bag = Parsed(() => SafeBag.GetInstance(element));
                    if (PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag.Equals(bag.BagID))
                    {
                        if (privateKey is not null)
                            throw new IOException("The PKCS#12 file holds more than one private key; one is expected.");
                        EncryptedPrivateKeyInfo shroudedKey = Parsed(() => EncryptedPrivateKeyInfo.GetInstance(bag.BagValue));
                        byte[] pkcs8 = Decrypt(shroudedKey.EncryptionAlgorithm, passwordBytes, shroudedKey.GetEncryptedData());
                        try
                        {
                            privateKey = Parsed(() => KeyCodec.PrivateKey(pkcs8));
                        }
                        finally
                        {
                            CryptographicOperations.ZeroMemory(pkcs8);
                        }
                        alias = Attribute(bag, PkcsObjectIdentifiers.Pkcs9AtFriendlyName) is { } name ? DerBmpString.GetInstance(name).GetString() : null;
                        keyId = LocalKeyId(bag);
                    }
                    else if (PkcsObjectIdentifiers.CertBag.Equals(bag.BagID))
                    {
                        CertBag certificateBag = Parsed(() => CertBag.GetInstance(bag.BagValue));
                        if (!PkcsObjectIdentifiers.X509Certificate.Equals(certificateBag.CertID))
                            throw new IOException($"The PKCS#12 file holds a certificate of type {certificateBag.CertID.Id}, which is not read.");
                        certificates.Add((
                            Parsed(() => new X509CertificateParser().ReadCertificate(Asn1OctetString.GetInstance(certificateBag.CertValue).GetOctets())),
                            LocalKeyId(bag)));
                    }
                    else
                    {
                        throw new IOException($"The PKCS#12 file holds a bag of type {bag.BagID.Id}, which is not read.");
                    }
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(passwordBytes);
        }

        if (privateKey is null)
            throw new IOException("The PKCS#12 file holds 0 private keys; one is expected.");

        // The key's own certificate first: the one that carries the key's localKeyId.
        var chain = certificates
            .OrderBy(c => keyId is not null && c.KeyId is not null && c.KeyId.AsSpan().SequenceEqual(keyId) ? 0 : 1)
            .Select(c => c.Certificate)
            .ToList();
        return new Pkcs12Contents(privateKey, chain, alias);
    }

    /// <summary>Encrypts under PBES2: PBKDF2 with HMAC-SHA-256, a fresh salt and <see cref="Iterations"/>, then AES-256-CBC with a fresh IV.</summary>
    private static (AlgorithmIdentifier Algorithm, byte[] Ciphertext) Encrypt(byte[] passwordBytes, byte[] plaintext)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltLength);
        byte[] iv = RandomNumberGenerator.GetBytes(AesBlockLength);
        byte[] key = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, Iterations, HashAlgorithmName.SHA256, AesKeyLength);
        try
        {
            using var aes = Aes.Create();
            aes.Key = key;
            var derivation = new KeyDerivationFunc(PkcsObjectIdentifiers.IdPbkdf2,
                new Pbkdf2Params(salt, Iterations, new AlgorithmIdentifier(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance)));
            var scheme = new EncryptionScheme(NistObjectIdentifiers.IdAes256Cbc, new DerOctetString(iv));
            return (new AlgorithmIdentifier(PkcsObjectIdentifiers.IdPbeS2, new PbeS2Parameters(derivation, scheme)),
                aes.EncryptCbc(plaintext, iv, PaddingMode.PKCS7));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Decrypts what <see cref="Encrypt"/> wrote; any other algorithm is refused by name.</summary>
    private static byte[] Decrypt(AlgorithmIdentifier algorithm, byte[] passwordBytes, byte[] ciphertext)
    {
        if (!PkcsObjectIdentifiers.IdPbeS2.Equals(algorithm.Algorithm))
            throw NotRead("encryption", algorithm.Algorithm);
        PbeS2Parameters parameters = Parsed(() => PbeS2Parameters.GetInstance(algorithm.Parameters));
        if (!PkcsObjectIdentifiers.IdPbkdf2.Equals(parameters.KeyDerivationFunc.Algorithm))
            throw NotRead("key derivation", parameters.KeyDerivationFunc.Algorithm);
        Pbkdf2Params derivation = Parsed(() => Pbkdf2Params.GetInstance(parameters.KeyDerivationFunc.Parameters));
        if (!PkcsObjectIdentifiers.IdHmacWithSha256.Equals(derivation.Prf.Algorithm))
            throw NotRead("PBKDF2 function", derivation.Prf.Algorithm);
        if (!NistObjectIdentifiers.IdAes256Cbc.Equals(parameters.EncryptionScheme.Algorithm))
            throw NotRead("cipher", parameters.EncryptionScheme.Algorithm);
        if (derivation.KeyLength is { } keyLength && !keyLength.Equals(Org.BouncyCastle.Math.BigInteger.ValueOf(AesKeyLength)))
            throw new IOException("The PKCS#12 file names a key length that is not AES-256's.");
        byte[] iv = Parsed(() => Asn1OctetString.GetInstance(parameters.EncryptionScheme.Parameters).GetOctets());
        if (iv.Length != AesBlockLength)
            throw new IOException("The PKCS#12 file carries an AES IV of the wrong length.");

        byte[] key = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, derivation.GetSalt(), IterationsOf(derivation.IterationCount), HashAlgorithmName.SHA256, AesKeyLength);
        try
        {
            using var aes = Aes.Create();
            aes.Key = key;
            return aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
        }
        catch (CryptographicException ex)
        {
            throw new IOException("A part of the PKCS#12 file does not decrypt under the password.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// HMAC-SHA-256 over the authenticated safe, under the key RFC 7292 appendix B derives from
    /// the password (as a BMPString with its terminator), the salt and the iteration count.
    /// </summary>
    private static byte[] Mac(string password, byte[] salt, int iterations, byte[] authenticatedSafe)
    {
        byte[] passwordBytes = PbeParametersGenerator.Pkcs12PasswordToBytes(password.ToCharArray());
        var generator = new Pkcs12ParametersGenerator(new Sha256Digest());
        generator.Init(passwordBytes, salt, iterations);
        byte[] key = ((KeyParameter)generator.GenerateDerivedMacParameters(MacLength * 8)).GetKey();
        try
        {
            return HMACSHA256.HashData(key, authenticatedSafe);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(passwordBytes);
        }
    }

    private static int IterationsOf(Org.BouncyCastle.Math.BigInteger count)
    {
        if (count.SignValue <= 0 || count.BitLength > 31 || count.IntValue > MaxIterations)
            throw new IOException($"The PKCS#12 file asks for {count} key derivation iterations; at most {MaxIterations} are run.");
        return count.IntValue;
    }

    private static Asn1Encodable? Attribute(SafeBag bag, DerObjectIdentifier type)
    {
        if (bag.BagAttributes is null)
            return null;
        foreach (Asn1Encodable element in bag.BagAttributes)
        {
            Asn1Sequence attribute = Parsed(() => Asn1Sequence.GetInstance(element));
            if (attribute.Count == 2 && type.Equals(attribute[0]) && Parsed(() => Asn1Set.GetInstance(attribute[1])) is { Count: > 0 } values)
                return values[0];
        }
        return null;
    }

    private static byte[]? LocalKeyId(SafeBag bag)
        => Attribute(bag, PkcsObjectIdentifiers.Pkcs9AtLocalKeyID) is { } id ? Parsed(() => Asn1OctetString.GetInstance(id).GetOctets()) : null;

    private static IOException NotRead(string what, DerObjectIdentifier algorithm)
        => new($"The PKCS#12 file uses the {what} algorithm {algorithm.Id}, which is not read here: "
            + "a file with an HMAC-SHA-256 MAC is read when it uses PBES2 with PBKDF2-HMAC-SHA-256 and AES-256-CBC.");

    /// <summary>Runs a decoding step, turning what a malformed structure throws into the one exception <see cref="Read"/> documents.</summary>
    private static T Parsed<T>(Func<T> decode)
    {
        try
        {
            return decode() ?? throw new IOException("The PKCS#12 file is not well formed.");
        }
        catch (Exception ex) when (ex is not IOException)
        {
            throw new IOException("The PKCS#12 file is not well formed: " + ex.Message, ex);
        }
    }
}
