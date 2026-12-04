using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Keystore.Adapters;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The stored end-entity keys: private keys a version up to 0.2.0 generated for a request and
/// kept, wrapped, on the request and certificate rows. No keystore holds them. This half of the
/// signer reads one for an export (<see cref="UnwrapStoredEndEntityKeyAsync"/>) and moves one
/// off the RSA-OAEP wrap (<see cref="RewrapStoredKeyAsync"/>).
/// </summary>
/// <remarks>
/// How a row's content key is wrapped is what the row says (<see cref="StoredKeyWrap"/>). A row
/// with no marker predates the column and is read by the rule the builds that wrote it used:
/// RSA-OAEP when the wrapping CA key is RSA, the passphrase-derived wrap otherwise. A wrap that
/// does not open the way its row says is refused; it is never tried the other way.
/// </remarks>
public sealed partial class InProcessSigningService
{
    /// <summary>The wrap of a stored key as its row holds it, whichever table the row is in.</summary>
    private sealed record StoredWrap(byte[]? WrappedKey, byte[]? Iv, byte[]? Ciphertext, string? Marker, string? WrappingSerial)
    {
        public static StoredWrap Of(CertificateEntity row)
            => new(row.EncryptedAesForPrivateKey, row.AesKeyEncryptionIv, row.EncryptedPrivateKey, row.PrivateKeyWrap, row.EncryptionCertSerialNumber);

        public static StoredWrap Of(CertRequestEntity row)
            => new(row.EncryptedAesForPrivateKey, row.AesKeyEncryptionIv, row.EncryptedPrivateKey, row.PrivateKeyWrap, row.EncryptionCertSerialNumber);
    }

    /// <inheritdoc />
    /// <remarks>
    /// The context is judged first (<see cref="JudgeRewrapContext"/>), then the row
    /// (<see cref="JudgeStoredKeyRowAsync"/>): only a stored end-entity key is re-wrapped. The
    /// old wrap is opened and the whole stored key decrypted before anything is written, so a
    /// row that is corrupt anywhere is left alone. The new wrap is checked in memory, written
    /// with a statement that changes the row only while it still holds the wrap that was read,
    /// and read back and opened before the transaction commits; the old wrap is gone only then.
    /// The audit row of a write is written before that commit, so a signer that runs
    /// fail-closed and cannot record the write does not make it. The audit row carries the
    /// row's reference, the id of the CA key the wrap is bound to and the hash of the wrapped
    /// content key the row holds afterwards.
    /// </remarks>
    public async Task<StoredKeyRewrapOutcome> RewrapStoredKeyAsync(StoredKeyRef stored, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stored);
        ArgumentNullException.ThrowIfNull(context);

        var auditKey = stored.Holder == StoredKeyHolder.Certificate ? new KeyRef(stored.RowId) : null;
        Task Record(Rewrap decided) => decided.Refusal != null
            ? RecordAsync("RewrapStoredKey", context, auditKey, null, allowed: false, decided.Refusal.Message, decided.WrappedKeyHash, cancellationToken,
                wrappingKeyId: decided.WrappingKeyId, summary: StoredKeySummary(stored, null))
            : RecordAsync("RewrapStoredKey", context, auditKey, null, allowed: true, reason: null, decided.WrappedKeyHash, cancellationToken,
                wrappingKeyId: decided.WrappingKeyId, summary: StoredKeySummary(stored, decided.Outcome));

        var done = new Rewrap(default, null, null, JudgeRewrapContext(context));
        if (done.Refusal == null)
            done = await RewrapAsync(stored, Record, cancellationToken);
        if (!done.Recorded)
            await Record(done);
        if (done.Refusal != null)
            throw done.Refusal;
        return done.Outcome;
    }

    /// <summary>
    /// What a re-wrap came to: its outcome or its refusal, with what the audit row says of it.
    /// <see cref="Recorded"/> is set when the audit row was written before the row's change was
    /// committed, which is how a write is recorded: a signer that cannot record it does not make it.
    /// </summary>
    private sealed record Rewrap(StoredKeyRewrapOutcome Outcome, byte[]? WrappedKeyHash, string? WrappingKeyId, SigningRefusedException? Refusal)
    {
        public bool Recorded { get; init; }

        public static Rewrap Refused(SigningRefusalReason reason, string message, byte[]? wrappedKeyHash = null, string? wrappingKeyId = null)
            => new(default, wrappedKeyHash, wrappingKeyId, new SigningRefusedException(reason, message));
    }

    /// <summary>
    /// The row a <c>RewrapStoredKey</c> decision was about and, when allowed, what was done, for
    /// <see cref="SignerAuditEntity.Summary"/>: a request row has no key reference to record.
    /// </summary>
    private static string StoredKeySummary(StoredKeyRef stored, StoredKeyRewrapOutcome? outcome)
        => outcome == null
            ? $"{{\"holder\":\"{stored.Holder}\",\"row\":\"{stored.RowId:D}\"}}"
            : $"{{\"holder\":\"{stored.Holder}\",\"row\":\"{stored.RowId:D}\",\"outcome\":\"{outcome}\"}}";

    /// <summary>
    /// What a re-wrap needs of its context: the signer unlocked, a named caller, and the one
    /// purpose that permits it. The caller cannot know which CA wrapped a row, so the context is
    /// held to no CA or space; the row decides whose key opens it.
    /// </summary>
    private SigningRefusedException? JudgeRewrapContext(SigningContext context)
    {
        if (!_unlocked)
            return new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer has not unlocked its keystore.");
        if (string.IsNullOrWhiteSpace(context.Caller))
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "A stored key is re-wrapped for a named caller; a context with no caller re-wraps nothing.");
        if (context.Purpose != SigningPurpose.StoredKeyRewrap)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A stored key is re-wrapped only under a {SigningPurpose.StoredKeyRewrap} context, not {context.Purpose}.");
        return null;
    }

    /// <summary>
    /// Reads the row, judges it, opens its wrap and, for an RSA-OAEP wrap, replaces it. Every
    /// refusal here leaves the row exactly as it was. A write is handed to
    /// <paramref name="record"/> before it is committed, and is not committed when that throws.
    /// </summary>
    private async Task<Rewrap> RewrapAsync(StoredKeyRef stored, Func<Rewrap, Task> record, CancellationToken cancellationToken)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();

        var (wrap, refusal) = await JudgeStoredKeyRowAsync(db, stored, cancellationToken);
        if (refusal != null)
            return new Rewrap(default, null, null, refusal);
        if (wrap!.WrappedKey == null)
            return Rewrap.Refused(SigningRefusalReason.UnknownKey, $"The row {stored} holds no stored key.");

        var before = SHA256.HashData(wrap.WrappedKey);
        if (wrap.Iv == null || wrap.Ciphertext == null)
            return Rewrap.Refused(SigningRefusalReason.IntegrityFailure,
                $"The stored key on {stored} is incomplete: its wrapped content key is there and its ciphertext or nonce is not.", before);
        if (wrap.Marker == StoredKeyWrap.Passphrase)
            return new Rewrap(StoredKeyRewrapOutcome.AlreadyCurrent, before, null, null);
        if (wrap.Marker != null)
            return Rewrap.Refused(SigningRefusalReason.OperationUnsupported,
                $"The stored key on {stored} says its wrap is '{wrap.Marker}', which this signer does not know.", before);

        var (wrapper, software, wrapperRefusal) = ResolveStoredKeyWrapper(wrap, stored.ToString());
        if (wrapperRefusal != null)
            return new Rewrap(default, before, null, wrapperRefusal);
        var wrapperPublic = KeyCodec.PublicKeyOf(wrapper!);
        var wrappingKeyId = SpkiDigest(wrapper!) is { } digest ? WrappedSecretEnvelope.KeyIdText(digest) : null;

        var passphrase = KeyWrappingPassphrase();
        if (passphrase == null)
            return Rewrap.Refused(SigningRefusalReason.OperationUnsupported,
                "The signer has no key-wrapping passphrase, so it cannot place a stored key on the passphrase-derived wrap.", before, wrappingKeyId);

        byte[]? clear = null;
        byte[]? check = null;
        try
        {
            var rsaWrapped = wrapperPublic is RsaKeyParameters;
            try
            {
                clear = Pkcs8Of(rsaWrapped
                    ? KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(wrap.WrappedKey, wrap.Iv, wrap.Ciphertext, software!.PrivateKey)
                    : KeyEncryptionUtil.DecryptPrivateKey(wrap.WrappedKey, wrap.Iv, wrap.Ciphertext, wrapperPublic, passphrase));
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Signer: the stored key on {Stored} does not open ({Error}); it was left as it is.", stored, ex.GetType().Name);
                return Rewrap.Refused(SigningRefusalReason.IntegrityFailure,
                    rsaWrapped
                        ? $"The stored key on {stored} is wrapped with RSA-OAEP and does not open under the key of the CA its row names; it was left as it is."
                        : $"The stored key on {stored} does not open as the passphrase-derived wrap its CA key's type gives it; it was left as it is.",
                    before, wrappingKeyId);
            }

            var newWrappedKey = rsaWrapped
                ? KeyEncryptionUtil.RewrapRsaWrappedKey(wrap.WrappedKey, software!.PrivateKey, wrapperPublic, passphrase)
                : wrap.WrappedKey;
            if (rsaWrapped)
            {
                check = Pkcs8Of(KeyEncryptionUtil.DecryptPrivateKey(newWrappedKey, wrap.Iv, wrap.Ciphertext, wrapperPublic, passphrase));
                if (!CryptographicOperations.FixedTimeEquals(clear, check))
                    return Rewrap.Refused(SigningRefusalReason.IntegrityFailure,
                        $"The new wrap of the stored key on {stored} did not open to the same key; nothing was written.", before, wrappingKeyId);
            }

            var done = new Rewrap(rsaWrapped ? StoredKeyRewrapOutcome.Rewrapped : StoredKeyRewrapOutcome.Confirmed,
                SHA256.HashData(newWrappedKey), wrappingKeyId, null) { Recorded = true };
            var written = await ReplaceStoredWrapAsync(db, stored, wrap.WrappedKey, newWrappedKey, cancellationToken, beforeCommit: () => record(done), stillOpens: row =>
            {
                if (row.Marker != StoredKeyWrap.Passphrase || row.WrappedKey == null || row.Iv == null || row.Ciphertext == null)
                    return false;
                var reread = Pkcs8Of(KeyEncryptionUtil.DecryptPrivateKey(row.WrappedKey, row.Iv, row.Ciphertext, wrapperPublic, passphrase));
                try
                {
                    return CryptographicOperations.FixedTimeEquals(clear, reread);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(reread);
                }
            });

            switch (written)
            {
                case WrapWrite.Written:
                    _logger.LogInformation("Signer: the stored key on {Stored} is on the passphrase-derived wrap ({How}).", stored,
                        rsaWrapped ? "moved off RSA-OAEP" : "it already was; the row now says so");
                    return done;
                case WrapWrite.AlreadyCurrent:
                    return new Rewrap(StoredKeyRewrapOutcome.AlreadyCurrent, null, wrappingKeyId, null);
                case WrapWrite.DidNotVerify:
                    return Rewrap.Refused(SigningRefusalReason.IntegrityFailure,
                        $"The stored key on {stored} did not read back as it was written; the write was undone and the row is as it was.", before, wrappingKeyId);
                default:
                    return Rewrap.Refused(SigningRefusalReason.IntegrityFailure,
                        $"The row {stored} changed while its stored key was being re-wrapped; nothing was written.", before, wrappingKeyId);
            }
        }
        finally
        {
            if (clear != null) CryptographicOperations.ZeroMemory(clear);
            if (check != null) CryptographicOperations.ZeroMemory(check);
        }
    }

    private static byte[] Pkcs8Of(AsymmetricKeyParameter privateKey) => KeyCodec.PrivateKeyInfoOf(privateKey).GetDerEncoded();

    /// <summary>
    /// Whether the row <paramref name="stored"/> names holds a stored end-entity key, and its
    /// wrap. A certificate row must classify as <see cref="KeyKind.EndEntity"/>. A request row
    /// has no certificate to classify until it is issued, so it is judged by what it asks for:
    /// not an infrastructure request, not made under a CA certificate profile, and, once issued,
    /// the certificate it issued is an end-entity certificate.
    /// </summary>
    private async Task<(StoredWrap? Wrap, SigningRefusedException? Refusal)> JudgeStoredKeyRowAsync(
        ModularCADbContext db, StoredKeyRef stored, CancellationToken cancellationToken)
    {
        if (stored.Holder == StoredKeyHolder.Certificate)
        {
            var owner = await ClassifyAsync(stored.RowId, cancellationToken);
            if (owner == null)
                return (null, new SigningRefusedException(SigningRefusalReason.UnknownKey, $"No certificate {stored.RowId} is known to the signer."));
            if (owner.Kind != KeyKind.EndEntity)
                return (null, NotAnEndEntityKey(stored, $"it is the certificate of a {owner.Kind} key"));
            var row = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == stored.RowId, cancellationToken);
            return row == null
                ? (null, new SigningRefusedException(SigningRefusalReason.UnknownKey, $"No certificate {stored.RowId} is known to the signer."))
                : (StoredWrap.Of(row), null);
        }

        if (stored.Holder != StoredKeyHolder.CertificateRequest)
            return (null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported, $"'{stored.Holder}' is not a table that holds stored keys."));

        var request = await db.CertificateRequests.AsNoTracking().FirstOrDefaultAsync(r => r.Id == stored.RowId, cancellationToken);
        if (request == null)
            return (null, new SigningRefusedException(SigningRefusalReason.UnknownKey, $"No certificate request {stored.RowId} is known to the signer."));
        if (request.IsInfrastructureCert)
            return (null, NotAnEndEntityKey(stored, "it is the request of an infrastructure certificate"));
        if (request.CertProfileId is Guid profileId
            && await db.CertProfiles.AsNoTracking().AnyAsync(p => p.Id == profileId && p.IsCaProfile, cancellationToken))
            return (null, NotAnEndEntityKey(stored, "it was made under a CA certificate profile"));
        if (request.IssuedCertificateId is Guid issuedId)
        {
            var issued = await ClassifyAsync(issuedId, cancellationToken);
            if (issued != null && issued.Kind != KeyKind.EndEntity)
                return (null, NotAnEndEntityKey(stored, $"it issued the certificate of a {issued.Kind} key"));
        }
        return (StoredWrap.Of(request), null);
    }

    private static SigningRefusedException NotAnEndEntityKey(StoredKeyRef stored, string why)
        => new(SigningRefusalReason.PurposeNotPermitted,
            $"The row {stored} does not hold a stored end-entity key: {why}. Only a stored end-entity key is re-wrapped.");

    /// <summary>
    /// The CA certificate that wrapped a stored key, and that CA's software key: the CA the row
    /// names by serial or, for a row older than that column, the system signing CA. A row
    /// written by 0.4.5 or earlier may name the serial in the minimal form, so it is normalized.
    /// </summary>
    private (X509Certificate? Wrapper, SoftwarePrivateKeyHandle? Key, SigningRefusedException? Refusal) ResolveStoredKeyWrapper(StoredWrap wrap, string what)
    {
        var trusted = _keystore.GetTrustedAuthorities();
        X509Certificate? wrapper = null;
        if (!string.IsNullOrEmpty(wrap.WrappingSerial))
        {
            var wrappedUnder = CertificateUtil.NormalizeSerialForLookup(wrap.WrappingSerial);
            wrapper = trusted.FirstOrDefault(ca => CertificateUtil.FormatSerialNumber(ca.SerialNumber) == wrappedUnder);
        }
        wrapper ??= trusted.FirstOrDefault(ca => ca.SubjectDN.ToString().Contains("System", StringComparison.OrdinalIgnoreCase));
        var handle = wrapper == null ? null : _keystore.GetPrivateKeyFor(wrapper);
        if (handle == null)
            return (null, null, new SigningRefusedException(SigningRefusalReason.UnknownKey,
                $"The stored key of {what} is wrapped under a CA the signer holds no key for ({wrap.WrappingSerial ?? "unrecorded"})."));
        if (handle is not SoftwarePrivateKeyHandle software)
            return (null, null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The stored key of {what} is wrapped under a CA whose key is held on a token that cannot unwrap it."));
        return (wrapper, software, null);
    }

    /// <summary>The passphrase the passphrase-derived wrap is derived from, or null when this signer has none.</summary>
    private byte[]? KeyWrappingPassphrase()
    {
        try
        {
            return _keyWrapping?.GetPassphrase() is { Length: > 0 } passphrase ? passphrase : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>
    /// Opens a stored key the way its row says it is wrapped: the passphrase-derived wrap for a
    /// row marked <see cref="StoredKeyWrap.Passphrase"/>; for a row with no marker, RSA-OAEP when
    /// the wrapping CA key is RSA and the passphrase-derived wrap otherwise, as the builds that
    /// wrote such rows chose. One way is tried and no other.
    /// </summary>
    /// <exception cref="NotSupportedException">The row names a wrap this signer does not know.</exception>
    private AsymmetricKeyParameter OpenStoredKey(StoredWrap wrap, X509Certificate wrapper, SoftwarePrivateKeyHandle software)
    {
        var wrapperPublic = KeyCodec.PublicKeyOf(wrapper);
        if (wrap.Marker != null && wrap.Marker != StoredKeyWrap.Passphrase)
            throw new NotSupportedException("The row names a wrap this signer does not know.");
        if (wrap.Marker == null && wrapperPublic is RsaKeyParameters)
            return KeyEncryptionUtil.DecryptRsaWrappedPrivateKey(wrap.WrappedKey!, wrap.Iv!, wrap.Ciphertext!, software.PrivateKey);
        return KeyEncryptionUtil.DecryptPrivateKey(wrap.WrappedKey!, wrap.Iv!, wrap.Ciphertext!, wrapperPublic, KeyWrappingPassphrase()!);
    }

    private enum WrapWrite { Written, AlreadyCurrent, Changed, DidNotVerify }

    /// <summary>
    /// Writes <paramref name="newWrappedKey"/> and the <see cref="StoredKeyWrap.Passphrase"/>
    /// marker to the row, only if the row still has no marker and still holds
    /// <paramref name="oldWrappedKey"/>, then reads the row back and asks
    /// <paramref name="stillOpens"/> whether it opens; the transaction commits only when it
    /// does, and only after <paramref name="beforeCommit"/>, which records the write, has
    /// returned: when that throws nothing is committed. Two callers re-wrapping one row
    /// therefore cannot leave it with one's wrap and the other's marker: the second finds the
    /// row changed and writes nothing. The in-memory provider, which has neither a conditional
    /// UPDATE nor a transaction, gets a tracked check-and-set that is put back when the
    /// read-back or the record fails; it serves the unit tests only.
    /// </summary>
    private static async Task<WrapWrite> ReplaceStoredWrapAsync(ModularCADbContext db, StoredKeyRef stored, byte[] oldWrappedKey, byte[] newWrappedKey,
        CancellationToken cancellationToken, Func<StoredWrap, bool> stillOpens, Func<Task> beforeCommit)
    {
        if (!db.Database.IsRelational())
            return await ReplaceStoredWrapTrackedAsync(db, stored, oldWrappedKey, newWrappedKey, cancellationToken, stillOpens, beforeCommit);

        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        var changed = stored.Holder == StoredKeyHolder.Certificate
            ? await db.Certificates
                .Where(c => c.CertificateId == stored.RowId && c.PrivateKeyWrap == null && c.EncryptedAesForPrivateKey == oldWrappedKey)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(c => c.EncryptedAesForPrivateKey, newWrappedKey)
                    .SetProperty(c => c.PrivateKeyWrap, StoredKeyWrap.Passphrase), cancellationToken)
            : await db.CertificateRequests
                .Where(r => r.Id == stored.RowId && r.PrivateKeyWrap == null && r.EncryptedAesForPrivateKey == oldWrappedKey)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(r => r.EncryptedAesForPrivateKey, newWrappedKey)
                    .SetProperty(r => r.PrivateKeyWrap, StoredKeyWrap.Passphrase), cancellationToken);

        var now = await ReadStoredWrapAsync(db, stored, cancellationToken);
        if (changed != 1)
        {
            await transaction.RollbackAsync(cancellationToken);
            return now?.Marker == StoredKeyWrap.Passphrase ? WrapWrite.AlreadyCurrent : WrapWrite.Changed;
        }

        bool opens;
        try
        {
            opens = now != null && stillOpens(now);
        }
        catch (Exception)
        {
            opens = false;
        }
        if (!opens)
        {
            await transaction.RollbackAsync(cancellationToken);
            return WrapWrite.DidNotVerify;
        }
        await beforeCommit();
        await transaction.CommitAsync(cancellationToken);
        return WrapWrite.Written;
    }

    private static async Task<WrapWrite> ReplaceStoredWrapTrackedAsync(ModularCADbContext db, StoredKeyRef stored, byte[] oldWrappedKey, byte[] newWrappedKey,
        CancellationToken cancellationToken, Func<StoredWrap, bool> stillOpens, Func<Task> beforeCommit)
    {
        var certificate = stored.Holder == StoredKeyHolder.Certificate
            ? await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == stored.RowId, cancellationToken) : null;
        var request = stored.Holder == StoredKeyHolder.CertificateRequest
            ? await db.CertificateRequests.FirstOrDefaultAsync(r => r.Id == stored.RowId, cancellationToken) : null;
        var marker = certificate?.PrivateKeyWrap ?? request?.PrivateKeyWrap;
        var held = certificate?.EncryptedAesForPrivateKey ?? request?.EncryptedAesForPrivateKey;
        if (marker == StoredKeyWrap.Passphrase)
            return WrapWrite.AlreadyCurrent;
        if (marker != null || held == null || !held.AsSpan().SequenceEqual(oldWrappedKey))
            return WrapWrite.Changed;

        void Set(byte[] wrappedKey, string? wrap)
        {
            if (certificate != null) { certificate.EncryptedAesForPrivateKey = wrappedKey; certificate.PrivateKeyWrap = wrap; }
            if (request != null) { request.EncryptedAesForPrivateKey = wrappedKey; request.PrivateKeyWrap = wrap; }
        }

        Set(newWrappedKey, StoredKeyWrap.Passphrase);
        await db.SaveChangesAsync(cancellationToken);
        db.ChangeTracker.Clear();

        bool opens;
        try
        {
            opens = await ReadStoredWrapAsync(db, stored, cancellationToken) is { } now && stillOpens(now);
        }
        catch (Exception)
        {
            opens = false;
        }
        if (opens)
        {
            try
            {
                await beforeCommit();
                return WrapWrite.Written;
            }
            catch
            {
                await PutBackAsync();
                throw;
            }
        }

        await PutBackAsync();
        return WrapWrite.DidNotVerify;

        async Task PutBackAsync()
        {
            certificate = stored.Holder == StoredKeyHolder.Certificate
                ? await db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == stored.RowId, CancellationToken.None) : null;
            request = stored.Holder == StoredKeyHolder.CertificateRequest
                ? await db.CertificateRequests.FirstOrDefaultAsync(r => r.Id == stored.RowId, CancellationToken.None) : null;
            Set(oldWrappedKey, null);
            await db.SaveChangesAsync(CancellationToken.None);
        }
    }

    private static async Task<StoredWrap?> ReadStoredWrapAsync(ModularCADbContext db, StoredKeyRef stored, CancellationToken cancellationToken)
    {
        if (stored.Holder == StoredKeyHolder.Certificate)
            return await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == stored.RowId, cancellationToken) is { } certificate
                ? StoredWrap.Of(certificate) : null;
        return await db.CertificateRequests.AsNoTracking().FirstOrDefaultAsync(r => r.Id == stored.RowId, cancellationToken) is { } request
            ? StoredWrap.Of(request) : null;
    }
}
