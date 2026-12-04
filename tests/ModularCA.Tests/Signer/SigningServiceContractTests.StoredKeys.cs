using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The contract of <see cref="ISigningService.RewrapStoredKeyAsync"/>: a stored end-entity key
/// wrapped with RSA-OAEP is moved to the passphrase-derived wrap on its own row and still
/// exports to the same key; nothing else is re-wrapped; a row that cannot be moved is left
/// exactly as it was; every decision is audited. Bound to both implementations as the rest of
/// the suite is.
/// </summary>
public abstract partial class SigningServiceContractTests
{
    private static readonly SigningContext Rewrapping = new(Caller, SigningPurpose.StoredKeyRewrap, null, null);

    private static StoredKeyRef LeafRow(SignerTestWorld world) => new(StoredKeyHolder.Certificate, world["leaf"].Ref.CertificateId);

    private static AsymmetricKeyParameter StoredLeafKey(SignerTestWorld world) => KeyCodec.PrivateKey(world["leaf"].PrivateKeyPkcs8);

    private static AsymmetricKeyParameter CaRsaPrivate(SignerTestWorld world) => KeyCodec.PrivateKey(world["ca-rsa"].PrivateKeyPkcs8);

    private static string SerialOf(SignerTestWorld world, string key) => CertificateUtil.FormatSerialNumber(world[key].Certificate.SerialNumber);

    private static CertificateEntity CertificateRow(SignerTestWorld world, Guid id)
    {
        using var db = world.OpenDb();
        return db.Certificates.AsNoTracking().Single(c => c.CertificateId == id);
    }

    private static CertRequestEntity RequestRow(SignerTestWorld world, Guid id)
    {
        using var db = world.OpenDb();
        return db.CertificateRequests.AsNoTracking().Single(r => r.Id == id);
    }

    private static void ChangeCertificate(SignerTestWorld world, Guid id, Action<CertificateEntity> change)
    {
        using var db = world.OpenDb();
        change(db.Certificates.Single(c => c.CertificateId == id));
        db.SaveChanges();
    }

    /// <summary>A request row holding the leaf's key as 0.2.0 stored one: RSA-OAEP under <c>ca-rsa</c>, no marker.</summary>
    private static Guid SeedStoredRequest(SignerTestWorld world, Action<CertRequestEntity>? change = null)
    {
        var wrap = LegacyStoredKeyWrap.RsaOaep(world["ca-rsa"].PublicKey, StoredLeafKey(world));
        var row = new CertRequestEntity
        {
            CSR = "stored-request", Subject = "CN=stored.request.test", Status = "Pending",
            EncryptedAesForPrivateKey = wrap.WrappedKey, AesKeyEncryptionIv = wrap.Iv, EncryptedPrivateKey = wrap.Ciphertext,
            EncryptionCertSerialNumber = SerialOf(world, "ca-rsa"),
        };
        change?.Invoke(row);
        using var db = world.OpenDb();
        db.CertificateRequests.Add(row);
        db.SaveChanges();
        return row.Id;
    }

    private static byte[] StoredPkcs8(AsymmetricKeyParameter key) => KeyCodec.PrivateKeyInfoOf(key).GetDerEncoded();

    /// <summary>
    /// The row of 0.2.x (OAEP with SHA-256) and the row of the earliest builds (OAEP with SHA-1)
    /// both move, keep their ciphertext, and export through the real export path to the key they
    /// held. The new wrap opens with the passphrase and the CA's public key, and with neither
    /// the CA private key alone nor another passphrase.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_stored_key_wrapped_with_rsa_oaep_is_rewrapped_and_exports_to_the_same_key(bool sha1)
    {
        var world = SignerTestWorld.Create();
        var id = world["leaf"].Ref.CertificateId;
        if (sha1)
        {
            var legacy = LegacyStoredKeyWrap.RsaOaep(world["ca-rsa"].PublicKey, StoredLeafKey(world), sha1: true);
            ChangeCertificate(world, id, row =>
            {
                row.EncryptedAesForPrivateKey = legacy.WrappedKey;
                row.AesKeyEncryptionIv = legacy.Iv;
                row.EncryptedPrivateKey = legacy.Ciphertext;
            });
        }
        var before = CertificateRow(world, id);
        Assert.Null(before.PrivateKeyWrap);
        Assert.Equal(256, before.EncryptedAesForPrivateKey!.Length);
        var signer = await CreateSignerAsync(world);

        var outcome = await signer.RewrapStoredKeyAsync(LeafRow(world), Rewrapping);

        Assert.Equal(StoredKeyRewrapOutcome.Rewrapped, outcome);
        var after = CertificateRow(world, id);
        Assert.Equal(StoredKeyWrap.Passphrase, after.PrivateKeyWrap);
        Assert.Equal(KeyEncryptionUtil.PassphraseWrapLength, after.EncryptedAesForPrivateKey!.Length);
        Assert.NotEqual(before.EncryptedAesForPrivateKey, after.EncryptedAesForPrivateKey);
        Assert.Equal(before.AesKeyEncryptionIv, after.AesKeyEncryptionIv);
        Assert.Equal(before.EncryptedPrivateKey, after.EncryptedPrivateKey);
        Assert.Equal(before.EncryptionCertSerialNumber, after.EncryptionCertSerialNumber);

        var pkcs12 = await signer.ExportKeyAsync(world["leaf"].Ref, new ExportWrap(ExportWrap.Pkcs12, "pw"), ContextFor(world, "leaf", SigningPurpose.Export));
        var (exported, chain) = OpenPkcs12(pkcs12, "pw");
        Assert.Equal(world["leaf"].PrivateKeyPkcs8, Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(exported).GetDerEncoded());
        Assert.Equal(world["leaf"].Certificate, chain[0]);

        Assert.ThrowsAny<Exception>(() => KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(
            after.EncryptedAesForPrivateKey, after.AesKeyEncryptionIv!, after.EncryptedPrivateKey!, CaRsaPrivate(world)));
        Assert.ThrowsAny<Exception>(() => KeyEncryptionUtil.DecryptPrivateKey(
            after.EncryptedAesForPrivateKey, after.AesKeyEncryptionIv!, after.EncryptedPrivateKey!, world["ca-rsa"].PublicKey, "another passphrase"u8.ToArray()));
        Assert.Equal(world["leaf"].PrivateKeyPkcs8, StoredPkcs8(KeyEncryptionUtil.DecryptPrivateKey(
            after.EncryptedAesForPrivateKey, after.AesKeyEncryptionIv!, after.EncryptedPrivateKey!, world["ca-rsa"].PublicKey, SignerTestWorld.KeyWrappingPassphrase)));
    }

    [Fact]
    public async Task A_second_rewrap_of_a_row_answers_that_it_is_current_and_writes_nothing()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        Assert.Equal(StoredKeyRewrapOutcome.Rewrapped, await signer.RewrapStoredKeyAsync(LeafRow(world), Rewrapping));
        var first = CertificateRow(world, world["leaf"].Ref.CertificateId);

        Assert.Equal(StoredKeyRewrapOutcome.AlreadyCurrent, await signer.RewrapStoredKeyAsync(LeafRow(world), Rewrapping));

        var second = CertificateRow(world, world["leaf"].Ref.CertificateId);
        Assert.Equal(first.EncryptedAesForPrivateKey, second.EncryptedAesForPrivateKey);
        Assert.Equal(first.PrivateKeyWrap, second.PrivateKeyWrap);
    }

    /// <summary>
    /// A row an earlier version wrote under a CA whose key is not RSA is already on the
    /// passphrase-derived wrap. It is opened as that, marked, and not otherwise changed.
    /// </summary>
    [Fact]
    public async Task A_stored_key_under_a_ca_key_that_is_not_rsa_is_marked_and_its_wrap_is_left()
    {
        var world = SignerTestWorld.Create();
        var id = world["leaf"].Ref.CertificateId;
        var wrap = KeyEncryptionUtil.EncryptPrivateKey(world["ca-ec"].PublicKey, StoredLeafKey(world), SignerTestWorld.KeyWrappingPassphrase);
        ChangeCertificate(world, id, row =>
        {
            row.EncryptedAesForPrivateKey = wrap.aesKeyEncrypted;
            row.AesKeyEncryptionIv = wrap.iv;
            row.EncryptedPrivateKey = wrap.encryptedPrivateKey;
            row.EncryptionCertSerialNumber = SerialOf(world, "ca-ec");
        });
        var signer = await CreateSignerAsync(world);

        Assert.Equal(StoredKeyRewrapOutcome.Confirmed, await signer.RewrapStoredKeyAsync(LeafRow(world), Rewrapping));

        var after = CertificateRow(world, id);
        Assert.Equal(StoredKeyWrap.Passphrase, after.PrivateKeyWrap);
        Assert.Equal(wrap.aesKeyEncrypted, after.EncryptedAesForPrivateKey);
        var pkcs12 = await signer.ExportKeyAsync(world["leaf"].Ref, new ExportWrap(ExportWrap.Pkcs12, "pw"), ContextFor(world, "leaf", SigningPurpose.Export));
        Assert.Equal(world["leaf"].PrivateKeyPkcs8, Org.BouncyCastle.Pkcs.PrivateKeyInfoFactory.CreatePrivateKeyInfo(OpenPkcs12(pkcs12, "pw").PrivateKey).GetDerEncoded());
    }

    /// <summary>
    /// The marker decides how a row is read. A row marked as passphrase-wrapped under an RSA CA
    /// is not tried as RSA-OAEP when it does not open, and an unmarked row under an RSA CA is
    /// not tried as a passphrase wrap.
    /// </summary>
    [Fact]
    public async Task A_stored_key_is_read_the_one_way_its_row_says_and_no_other()
    {
        var world = SignerTestWorld.Create();
        var id = world["leaf"].Ref.CertificateId;
        var export = ContextFor(world, "leaf", SigningPurpose.Export);
        var wrap = new ExportWrap(ExportWrap.Pkcs12, "pw");
        var signer = await CreateSignerAsync(world);

        // An RSA-OAEP wrap whose row claims the passphrase-derived wrap: it would open as OAEP, and is not tried as it.
        ChangeCertificate(world, id, row => row.PrivateKeyWrap = StoredKeyWrap.Passphrase);
        var mislabelled = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ExportKeyAsync(world["leaf"].Ref, wrap, export));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, mislabelled.Reason);

        // A passphrase-derived wrap under the RSA CA whose row has no marker: it would open with the passphrase, and is not tried as it.
        var symmetric = KeyEncryptionUtil.EncryptPrivateKey(world["ca-rsa"].PublicKey, StoredLeafKey(world), SignerTestWorld.KeyWrappingPassphrase);
        ChangeCertificate(world, id, row =>
        {
            row.PrivateKeyWrap = null;
            row.EncryptedAesForPrivateKey = symmetric.aesKeyEncrypted;
            row.AesKeyEncryptionIv = symmetric.iv;
            row.EncryptedPrivateKey = symmetric.encryptedPrivateKey;
        });
        var unmarked = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ExportKeyAsync(world["leaf"].Ref, wrap, export));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, unmarked.Reason);

        // Marked as what it is, it exports.
        ChangeCertificate(world, id, row => row.PrivateKeyWrap = StoredKeyWrap.Passphrase);
        Assert.NotEmpty(await signer.ExportKeyAsync(world["leaf"].Ref, wrap, export));

        // A marker this signer does not know is not guessed at either.
        ChangeCertificate(world, id, row => row.PrivateKeyWrap = "Unheard");
        var unknown = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ExportKeyAsync(world["leaf"].Ref, wrap, export));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, unknown.Reason);
        var rewrap = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.RewrapStoredKeyAsync(LeafRow(world), Rewrapping));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, rewrap.Reason);
        Assert.Equal("Unheard", CertificateRow(world, id).PrivateKeyWrap);
    }

    /// <summary>The purposes that do not permit a re-wrap: every one but its own.</summary>
    public static IEnumerable<object[]> PurposesThatDoNotRewrap()
        => Enum.GetValues<SigningPurpose>().Where(p => p != SigningPurpose.StoredKeyRewrap).Select(p => new object[] { p });

    [Theory]
    [MemberData(nameof(PurposesThatDoNotRewrap))]
    public async Task A_rewrap_is_refused_under_every_purpose_but_its_own(SigningPurpose purpose)
    {
        var world = SharedWorld;
        var signer = await CreateSignerAsync(world);

        var ex = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.RewrapStoredKeyAsync(new StoredKeyRef(StoredKeyHolder.Certificate, world["leaf-unheld"].Ref.CertificateId),
                new SigningContext(Caller, purpose, world.SpaceA, world.CaRsaId)));

        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, ex.Reason);
    }

    [Fact]
    public async Task A_rewrap_without_a_named_caller_is_refused()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var before = CertificateRow(world, world["leaf"].Ref.CertificateId);

        foreach (var caller in new[] { "", "  " })
        {
            var ex = await Assert.ThrowsAsync<SigningRefusedException>(
                () => signer.RewrapStoredKeyAsync(LeafRow(world), new SigningContext(caller, SigningPurpose.StoredKeyRewrap, null, null)));
            Assert.Equal(SigningRefusalReason.ContextRequired, ex.Reason);
        }

        Assert.Equal(before.EncryptedAesForPrivateKey, CertificateRow(world, world["leaf"].Ref.CertificateId).EncryptedAesForPrivateKey);
        Assert.All(await ReadAuditAsync(world), row => Assert.Equal(SignerAuditEntity.RefusedOutcome, row.Outcome));
    }

    /// <summary>
    /// Only a stored end-entity key is re-wrapped. A CA, responder, TSA or CMP certificate's row
    /// is refused even when it carries a wrap, which is then left untouched; so is a CA
    /// certificate no CA row names. The stored-key purpose signs, decrypts and exports nothing.
    /// </summary>
    [Theory]
    [InlineData("ca-rsa")]
    [InlineData("ca-ec")]
    [InlineData("ocsp")]
    [InlineData("tsa")]
    [InlineData("cmp")]
    [InlineData("orphan")]
    [InlineData("keyless")]
    public async Task Nothing_that_is_not_a_stored_end_entity_key_is_rewrapped(string key)
    {
        var world = SignerTestWorld.Create();
        var id = world[key].Ref.CertificateId;
        var wrap = LegacyStoredKeyWrap.RsaOaep(world["ca-rsa"].PublicKey, StoredLeafKey(world));
        ChangeCertificate(world, id, row =>
        {
            row.EncryptedAesForPrivateKey = wrap.WrappedKey;
            row.AesKeyEncryptionIv = wrap.Iv;
            row.EncryptedPrivateKey = wrap.Ciphertext;
            row.EncryptionCertSerialNumber = SerialOf(world, "ca-rsa");
        });
        var signer = await CreateSignerAsync(world);

        var ex = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.RewrapStoredKeyAsync(new StoredKeyRef(StoredKeyHolder.Certificate, id), Rewrapping));

        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, ex.Reason);
        Assert.Contains("end-entity", ex.Message);
        var after = CertificateRow(world, id);
        Assert.Null(after.PrivateKeyWrap);
        Assert.Equal(wrap.WrappedKey, after.EncryptedAesForPrivateKey);

        var refused = Assert.Single(await ReadAuditAsync(world));
        Assert.Equal("RewrapStoredKey", refused.Operation);
        Assert.Equal(SignerAuditEntity.RefusedOutcome, refused.Outcome);
    }

    [Fact]
    public async Task The_stored_key_purpose_permits_nothing_but_the_rewrap()
    {
        var world = SharedWorld;
        var signer = await CreateSignerAsync(world);
        var context = new SigningContext(Caller, SigningPurpose.StoredKeyRewrap, world.SpaceA, world.CaRsaId);

        async Task Refused(Func<Task> operation)
            => Assert.Equal(SigningRefusalReason.PurposeNotPermitted, (await Assert.ThrowsAsync<SigningRefusedException>(operation)).Reason);

        await Refused(() => signer.SignAsync(world["ca-rsa"].Ref, AlgorithmFor(world, "ca-rsa"), Typed(world, "ca-rsa", SigningPurpose.Certificate), context));
        await Refused(() => signer.DecryptAsync(world["ca-rsa"].Ref, new byte[] { 1 }, context));
        await Refused(() => signer.ExportKeyAsync(world["leaf"].Ref, new ExportWrap(ExportWrap.Pkcs12, "pw"), context));
        await Refused(() => signer.WrapSecretAsync(SecretKind.CmpSharedSecret, new byte[] { 1 }, context));
        await Refused(() => signer.GenerateKeyAsync(new KeySpec("ECDSA", "P-256"), context));
    }

    [Fact]
    public async Task A_row_that_holds_no_stored_key_or_does_not_exist_is_refused_as_an_unknown_key()
    {
        var world = SharedWorld;
        var signer = await CreateSignerAsync(world);

        foreach (var stored in new[]
        {
            new StoredKeyRef(StoredKeyHolder.Certificate, world["leaf-unheld"].Ref.CertificateId),
            new StoredKeyRef(StoredKeyHolder.Certificate, Guid.NewGuid()),
            new StoredKeyRef(StoredKeyHolder.CertificateRequest, Guid.NewGuid()),
        })
        {
            var ex = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.RewrapStoredKeyAsync(stored, Rewrapping));
            Assert.Equal(SigningRefusalReason.UnknownKey, ex.Reason);
        }
    }

    /// <summary>
    /// A row that cannot be moved is left byte for byte: a wrapped key that is not the CA's, a
    /// private key ciphertext that does not authenticate, a stored key missing a part, and a row
    /// that names a CA the signer holds no key for.
    /// </summary>
    [Theory]
    [InlineData("wrapped-key", SigningRefusalReason.IntegrityFailure)]
    [InlineData("ciphertext", SigningRefusalReason.IntegrityFailure)]
    [InlineData("no-nonce", SigningRefusalReason.IntegrityFailure)]
    [InlineData("no-ca-key", SigningRefusalReason.UnknownKey)]
    public async Task A_stored_key_that_cannot_be_unwrapped_is_refused_and_its_row_is_left_as_it_was(string damage, SigningRefusalReason expected)
    {
        var world = SignerTestWorld.Create();
        var id = world["leaf"].Ref.CertificateId;
        ChangeCertificate(world, id, row =>
        {
            switch (damage)
            {
                case "wrapped-key": row.EncryptedAesForPrivateKey = Flipped(row.EncryptedAesForPrivateKey!, 17); break;
                case "ciphertext": row.EncryptedPrivateKey = Flipped(row.EncryptedPrivateKey!, 5); break;
                case "no-nonce": row.AesKeyEncryptionIv = null; break;
                case "no-ca-key": row.EncryptionCertSerialNumber = "0FEE"; break;
            }
        });
        var before = CertificateRow(world, id);
        var signer = await CreateSignerAsync(world);

        var ex = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.RewrapStoredKeyAsync(LeafRow(world), Rewrapping));

        Assert.Equal(expected, ex.Reason);
        var after = CertificateRow(world, id);
        Assert.Null(after.PrivateKeyWrap);
        Assert.Equal(before.EncryptedAesForPrivateKey, after.EncryptedAesForPrivateKey);
        Assert.Equal(before.AesKeyEncryptionIv, after.AesKeyEncryptionIv);
        Assert.Equal(before.EncryptedPrivateKey, after.EncryptedPrivateKey);
        var refused = Assert.Single(await ReadAuditAsync(world));
        Assert.Equal(SignerAuditEntity.RefusedOutcome, refused.Outcome);
        Assert.Equal(id, refused.KeyCertificateId);
    }

    /// <summary>A copy of <paramref name="bytes"/> with one bit of the byte at <paramref name="index"/> changed.</summary>
    private static byte[] Flipped(byte[] bytes, int index)
    {
        var copy = (byte[])bytes.Clone();
        copy[index] ^= 0x40;
        return copy;
    }

    /// <summary>
    /// A request row holds the same wrap as the certificate row it is carried to, and is moved
    /// the same way. A request for an infrastructure certificate, one made under a CA
    /// certificate profile and one that issued a CA's certificate do not hold an end-entity key.
    /// </summary>
    [Fact]
    public async Task A_stored_key_on_a_request_row_is_rewrapped_and_one_that_is_not_an_end_entity_key_is_refused()
    {
        var world = SignerTestWorld.Create();
        var caProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "stored-key-ca-profile", IsCaProfile = true, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        var leafProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "stored-key-leaf-profile", KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        using (var db = world.OpenDb())
        {
            db.CertProfiles.AddRange(caProfile, leafProfile);
            db.SaveChanges();
        }
        var pending = SeedStoredRequest(world, r => r.CertProfileId = leafProfile.Id);
        var issued = SeedStoredRequest(world, r => { r.Status = "Issued"; r.IssuedCertificateId = world["leaf-unheld"].Ref.CertificateId; });
        var infrastructure = SeedStoredRequest(world, r => r.IsInfrastructureCert = true);
        var underCaProfile = SeedStoredRequest(world, r => r.CertProfileId = caProfile.Id);
        var issuedCa = SeedStoredRequest(world, r => { r.Status = "Issued"; r.IssuedCertificateId = world["ca-ec"].Ref.CertificateId; });
        var signer = await CreateSignerAsync(world);

        foreach (var id in new[] { pending, issued })
        {
            var before = RequestRow(world, id);
            Assert.Equal(StoredKeyRewrapOutcome.Rewrapped, await signer.RewrapStoredKeyAsync(new StoredKeyRef(StoredKeyHolder.CertificateRequest, id), Rewrapping));
            var after = RequestRow(world, id);
            Assert.Equal(StoredKeyWrap.Passphrase, after.PrivateKeyWrap);
            Assert.Equal(before.EncryptedPrivateKey, after.EncryptedPrivateKey);
            Assert.Equal(world["leaf"].PrivateKeyPkcs8, StoredPkcs8(KeyEncryptionUtil.DecryptPrivateKey(
                after.EncryptedAesForPrivateKey!, after.AesKeyEncryptionIv!, after.EncryptedPrivateKey!, world["ca-rsa"].PublicKey, SignerTestWorld.KeyWrappingPassphrase)));
            Assert.Equal(StoredKeyRewrapOutcome.AlreadyCurrent, await signer.RewrapStoredKeyAsync(new StoredKeyRef(StoredKeyHolder.CertificateRequest, id), Rewrapping));
        }

        foreach (var id in new[] { infrastructure, underCaProfile, issuedCa })
        {
            var before = RequestRow(world, id);
            var ex = await Assert.ThrowsAsync<SigningRefusedException>(
                () => signer.RewrapStoredKeyAsync(new StoredKeyRef(StoredKeyHolder.CertificateRequest, id), Rewrapping));
            Assert.Equal(SigningRefusalReason.PurposeNotPermitted, ex.Reason);
            var after = RequestRow(world, id);
            Assert.Null(after.PrivateKeyWrap);
            Assert.Equal(before.EncryptedAesForPrivateKey, after.EncryptedAesForPrivateKey);
        }
    }

    /// <summary>
    /// The audit row of a re-wrap: the operation and purpose, the row it was about, the CA key
    /// the wrap is bound to, the peer, and the hash of the wrapped content key the row now
    /// holds. A refusal carries its reason. Nothing in either row is of the key.
    /// </summary>
    [Fact]
    public async Task A_rewrap_is_audited_with_the_row_the_ca_key_and_the_hash_of_the_new_wrap()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var request = SeedStoredRequest(world);

        await signer.RewrapStoredKeyAsync(LeafRow(world), Rewrapping);
        await signer.RewrapStoredKeyAsync(new StoredKeyRef(StoredKeyHolder.CertificateRequest, request), Rewrapping);
        await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.RewrapStoredKeyAsync(new StoredKeyRef(StoredKeyHolder.Certificate, world["ca-rsa"].Ref.CertificateId), Rewrapping));

        var rows = await ReadAuditAsync(world);
        Assert.Equal(3, rows.Count);
        Assert.All(rows, row =>
        {
            Assert.Equal("RewrapStoredKey", row.Operation);
            Assert.Equal("StoredKeyRewrap", row.Purpose);
            Assert.Equal(Caller, row.Caller);
            Assert.Equal(ExpectedPeerIdentity, row.PeerIdentity);
        });

        var caKeyId = Convert.ToHexStringLower(SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(world["ca-rsa"].PublicKey).GetDerEncoded()));
        var leafRow = CertificateRow(world, world["leaf"].Ref.CertificateId);
        Assert.Equal(SignerAuditEntity.AllowedOutcome, rows[0].Outcome);
        Assert.Equal(world["leaf"].Ref.CertificateId, rows[0].KeyCertificateId);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(leafRow.EncryptedAesForPrivateKey!)), rows[0].DataHash);
        Assert.Equal(caKeyId, rows[0].WrappingKeyId);
        Assert.Equal($"{{\"holder\":\"Certificate\",\"row\":\"{world["leaf"].Ref.CertificateId:D}\",\"outcome\":\"Rewrapped\"}}", rows[0].Summary);

        Assert.Equal(SignerAuditEntity.AllowedOutcome, rows[1].Outcome);
        Assert.Null(rows[1].KeyCertificateId);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(RequestRow(world, request).EncryptedAesForPrivateKey!)), rows[1].DataHash);
        Assert.Equal($"{{\"holder\":\"CertificateRequest\",\"row\":\"{request:D}\",\"outcome\":\"Rewrapped\"}}", rows[1].Summary);

        Assert.Equal(SignerAuditEntity.RefusedOutcome, rows[2].Outcome);
        Assert.Contains("end-entity", rows[2].Reason);
        Assert.Equal($"{{\"holder\":\"Certificate\",\"row\":\"{world["ca-rsa"].Ref.CertificateId:D}\"}}", rows[2].Summary);
    }
}
