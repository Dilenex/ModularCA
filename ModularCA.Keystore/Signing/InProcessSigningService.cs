using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Hsm;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The signer, in process: <see cref="ISigningService"/> over the keys the node decrypted from
/// its keystore at startup and the PKCS#11 keys it opened, held by <see cref="ISignerKeyRegistry"/>.
/// This is the implementation that runs behind the signer role once it is a separate process;
/// the node then talks to it through the same contract.
/// </summary>
/// <remarks>
/// <para>
/// A <see cref="KeyRef"/> names a certificate. The service classifies the key from what the
/// database already records about that certificate: a <c>CertificateAuthorities</c> row naming
/// it as the CA certificate makes it a CA key; naming it as the CA's OCSP responder, TSA or CMP
/// protection certificate makes it that kind of infrastructure key; a <c>Certificates</c> row
/// with no owning CA makes it an end-entity key; no row at all makes it unknown. The owning CA's
/// id and space come from the same row, and that is what the context is held to.
/// </para>
/// <para>
/// A key the signer generates or imports has no certificate yet. It is held pending, in the
/// signer's memory only, under a reference the signer mints, and signs only under the ceremony
/// or infrastructure context it was created in: that is how a new CA self-signs, signs its CSR, and
/// signs its infrastructure certificates before any row names it. <see cref="CommitKeyAsync"/>
/// binds the pending key to the certificate row that now carries its public key, persists the
/// pair through <see cref="ISignerKeyPersistence"/> and registers the identity; from then on the
/// key serves the policy for its kind. <see cref="RetireKeyAsync"/> discards a pending key. A
/// failure anywhere between generation and commit therefore leaves nothing on disk and nothing
/// that signs outside the ceremony that made it.
/// </para>
/// <para>
/// A signature is typed. Once the key and context pass the policy, <see cref="JudgeData"/>
/// parses the bytes as the one structure that key signs for that purpose
/// (<see cref="SignedDataTypes"/>) and refuses anything else, so a purpose label constrains what
/// is signed. A certificate asserting <c>cA=TRUE</c> is signed only for a pending key this
/// signer generated under a ceremony context for a new CA, and one carrying the OCSP-signing
/// EKU only for a pending delegated key it generated for the signing CA: a key from outside the
/// signer becomes neither, whatever the context claims.
/// </para>
/// <para>
/// The policy, keyed on kind and purpose, is in <see cref="JudgeSign"/>, <see cref="JudgeDecrypt"/>,
/// <see cref="JudgePending"/>, <see cref="JudgeKeyManagement"/> and <see cref="JudgeExport"/>. Every decision is written to the <see cref="ISignerAuditSink"/>
/// before the call returns. Classification is cached for a short while per certificate so a
/// signature costs one audit insert and nothing else once the key is known; a certificate never
/// changes kind, and the cache bounds how long a re-pointed responder certificate is still
/// believed to be one.
/// </para>
/// <para>
/// An SSH CA key has no certificate and takes none of those paths. A reference that names
/// <see cref="KeyRef.SshKeystore"/> is handled by the SSH half of this class
/// (<c>InProcessSigningService.SshKeys.cs</c>), which has its own pending keys, its own registry
/// entries and its own row, <c>SshCaKeys</c>; a reference that names any other keystore never
/// reaches an SSH key, and an SSH reference never reaches a certificate's key. The two halves
/// share the lock state, the ceremony check and the audit, and nothing else. What an SSH CA key
/// signs is in <c>InProcessSigningService.SshCertificates.cs</c>: a certificate the signer
/// builds from fields, never bytes.
/// </para>
/// </remarks>
public sealed partial class InProcessSigningService : ISigningService, IAsyncDisposable, IDisposable
{
    private static readonly TimeSpan ClassificationTtl = TimeSpan.FromSeconds(60);

    private readonly ISignerKeyRegistry _keystore;
    private readonly IServiceScopeFactory _scopes;
    private readonly ISignerAuditSink _audit;
    private readonly ISignerKeyPersistence _persistence;
    private readonly ILogger<InProcessSigningService> _logger;
    private readonly IKeyWrappingPassphraseProvider? _keyWrapping;
    private readonly bool _unlocked;
    private readonly string _backend;
    private readonly bool _failClosedOnAuditFailure;
    private readonly ConcurrentDictionary<Guid, CachedOwner> _owners = new();
    private readonly ConcurrentDictionary<Guid, PendingKey> _pending = new();
    private readonly IReadOnlyDictionary<string, HsmKeyRefusal> _hsmRefusals;
    private readonly SignerJournal? _journal;

    /// <summary>
    /// Creates the in-process signer.
    /// </summary>
    /// <param name="keystore">The keys the node holds, as loaded at startup and registered since.</param>
    /// <param name="scopes">Opens a database scope of the signer's own for classification and audit, independent of any caller's unit of work.</param>
    /// <param name="audit">Where decisions are recorded.</param>
    /// <param name="persistence">Where a committed key and its certificate are written durably.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="unlocked">Whether the keystore was decrypted; false in setup mode or after a failed load, when nothing can sign.</param>
    /// <param name="backend"><see cref="SignerHealth.Pkcs11Backend"/> when a PKCS#11 session is open, otherwise <see cref="SignerHealth.SoftwareBackend"/>.</param>
    /// <param name="keyWrapping">
    /// The keystore's secondary passphrase. The wrap of a stored end-entity key is derived from
    /// it, for exporting one and for moving one off RSA-OAEP, and so is the key of a sealed
    /// secret, together with the keystore key. Null for a signer that can only read a stored key
    /// still wrapped with RSA-OAEP, re-wraps none, seals secrets the legacy way, under the
    /// keystore key alone, and opens no secret sealed under the passphrase.
    /// </param>
    /// <param name="failClosedOnAuditFailure">
    /// Whether an audit row that cannot be written refuses the operation as
    /// <see cref="SigningRefusalReason.AuditUnavailable"/> instead of logging and proceeding.
    /// The signer role runs fail-closed: its audit is the only record of what was signed. In
    /// process the node's own audit still sees the operation, and the stage-1 behaviour stays.
    /// </param>
    /// <param name="hsmKeyRefusals">
    /// The CAs whose PKCS#11 key was found under their label but refused at load because it was
    /// ambiguous, not contained, or not the certificate's key. The registry holds no key for
    /// them; a request for one is refused as <see cref="SigningRefusalReason.CertificateMismatch"/>
    /// with the reason, and audited, rather than as an unknown key.
    /// </param>
    /// <param name="journal">
    /// The signer's issuance journal, or null for a signer that keeps none: one that never
    /// unlocks (setup mode, the command-line backup and restore), and tests. With a journal, a
    /// certificate, CRL or SSH certificate is returned only once its record is flushed to the
    /// journal's disk, and the journal's CRL and OCSP checks are made before signing.
    /// </param>
    public InProcessSigningService(
        ISignerKeyRegistry keystore,
        IServiceScopeFactory scopes,
        ISignerAuditSink audit,
        ISignerKeyPersistence persistence,
        ILogger<InProcessSigningService> logger,
        bool unlocked = true,
        string backend = SignerHealth.SoftwareBackend,
        IKeyWrappingPassphraseProvider? keyWrapping = null,
        bool failClosedOnAuditFailure = false,
        IReadOnlyCollection<HsmKeyRefusal>? hsmKeyRefusals = null,
        SignerJournal? journal = null)
    {
        _journal = journal;
        _hsmRefusals = (hsmKeyRefusals ?? Array.Empty<HsmKeyRefusal>())
            .GroupBy(r => CertificateKey(r.Certificate))
            .ToDictionary(g => g.Key, g => g.First());
        _keystore = keystore ?? throw new ArgumentNullException(nameof(keystore));
        _scopes = scopes ?? throw new ArgumentNullException(nameof(scopes));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _persistence = persistence ?? throw new ArgumentNullException(nameof(persistence));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _unlocked = unlocked;
        _backend = backend;
        _keyWrapping = keyWrapping;
        _failClosedOnAuditFailure = failClosedOnAuditFailure;
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key and the context are judged first (<see cref="JudgeSign"/>, <see cref="JudgePending"/>),
    /// then whether the CA it would issue for is in service (<see cref="JudgeCaServiceAsync"/>),
    /// then PQC Only mode for a certificate (<see cref="JudgePqcOnlySignatureAsync"/>), then the
    /// bytes: <see cref="JudgeData"/> parses them as the structure the purpose and
    /// the key sign and refuses anything else, so the purpose label constrains what is signed.
    /// A CA renewal, a re-key certificate or link certificate, a cross-certificate between two
    /// roots, and the self-signed certificate of a root's new key are then judged against the CA
    /// they are for, and a CRL asked to be a key's
    /// last against what a last CRL must be (<see cref="JudgeFinalCrlAsync"/>).
    /// A key in <see cref="KeyRef.SshKeystore"/> signs nothing here.
    /// With a journal, a CRL is first held to the newest one journaled for the CA key and an
    /// OCSP response to the newest journaled CRL (<see cref="JudgeJournalAsync"/>), and the
    /// signature over a certificate or a CRL is returned only once its record is flushed: one
    /// whose record cannot be written is refused as <see cref="SigningRefusalReason.JournalUnavailable"/>
    /// and the signature is dropped.
    /// </remarks>
    public async Task<byte[]> SignAsync(KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(data);
        ArgumentNullException.ThrowIfNull(context);

        var dataHash = SHA256.HashData(data);
        Resolution resolved;
        if (IsSshRef(key))
            resolved = new Resolution(null, null, null, new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The key {key} is an SSH CA key; SSH certificates are built and signed by the signer from their fields, never from bytes offered for a raw signature."));
        else
            resolved = await ResolveAsync(key, context, JudgeSign, JudgePending, cancellationToken);
        var refusal = resolved.Refusal ?? await JudgeCaServiceAsync(resolved, data, context, cancellationToken)
            ?? await JudgePqcOnlySignatureAsync(resolved, key, data, context, cancellationToken)
            ?? JudgeData(resolved, key, algorithm, data, context);
        refusal ??= JudgeCompositeAlgorithm(resolved.Handle, key, algorithm);
        if (refusal == null && context.Purpose == SigningPurpose.CaCertificateRenewal)
            refusal = await JudgeCaCertificateRenewalAsync(resolved.Owner!, key, algorithm, data, context, cancellationToken);
        if (refusal == null && context.Purpose == SigningPurpose.CaRekey)
            refusal = await JudgeCaRekeyAsync(resolved.Owner!, key, algorithm, data, context, cancellationToken);
        if (refusal == null && context.Purpose == SigningPurpose.CaCrossCertification)
            refusal = await JudgeCaCrossCertificationAsync(resolved.Owner!, algorithm, data, context, cancellationToken);
        if (refusal == null && resolved.Pending is { RekeyOfCaId: not null } rekeyKey && SignedDataTypes.TbsCertificate(data) is { } rekeyTbs)
            refusal = await JudgeRekeyKeyCertificateAsync(rekeyKey, key, algorithm, rekeyTbs, context, cancellationToken);
        FinalCrlSigned? finalCrl = null;
        var crlOwner = context.Purpose == SigningPurpose.Crl && resolved.Owner is { Kind: KeyKind.Ca } caOwner ? caOwner : null;
        if (refusal == null && crlOwner != null && SignedDataTypes.TbsCertList(data) is { } crlTbs)
            (finalCrl, refusal) = await JudgeFinalCrlAsync(crlOwner, key, crlTbs, context, cancellationToken);
        Func<byte[], Task>? journalRecord = null;
        if (refusal == null && _journal != null)
            (journalRecord, refusal) = await JudgeJournalAsync(resolved, data, context, cancellationToken);
        if (refusal != null)
        {
            await RecordAsync("Sign", context, key, algorithm, allowed: false, refusal.Message, dataHash, cancellationToken);
            throw refusal;
        }

        var signature = resolved.Handle!.Sign(data, algorithm.Name);
        if (journalRecord != null)
        {
            // Fail closed: what the journal cannot record is not returned.
            var unrecorded = await RecordInJournalAsync(() => journalRecord(signature));
            if (unrecorded != null)
            {
                await RecordAsync("Sign", context, key, algorithm, allowed: false, unrecorded.Message, dataHash, cancellationToken);
                throw unrecorded;
            }
        }
        if (crlOwner != null)
            NoteCrlSigned(crlOwner, finalCrl);
        await RecordAsync("Sign", context, key, algorithm, allowed: true, reason: null, dataHash, cancellationToken);
        return signature;
    }

    /// <summary>
    /// Runs a journal append and turns its failure into the refusal the caller gets: the
    /// signature exists and is not returned.
    /// </summary>
    private async Task<SigningRefusedException?> RecordInJournalAsync(Func<Task> append)
    {
        try
        {
            await append();
            return null;
        }
        catch (ModularCA.Journal.JournalUnavailableException ex)
        {
            _logger.LogError("Signer: the journal could not record what was signed, so it is not returned: {Message}", ex.Message);
            return new SigningRefusedException(SigningRefusalReason.JournalUnavailable,
                $"The signer signed and could not record it in its journal, so nothing is returned: {ex.Message}");
        }
        catch (JournalCheckException ex)
        {
            return new SigningRefusedException(SigningRefusalReason.CrlNotContinuous, ex.Message);
        }
    }

    /// <summary>
    /// What the journal has to say before a signature: whether the data is something it records
    /// (a certificate or a CRL), and whether its checks allow it. Returns the append to run with
    /// the signature, or a refusal; neither for data the journal does not record.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A to-be-signed certificate is recorded whichever key signs it: a CA key under
    /// <see cref="SigningPurpose.Certificate"/>, or a generated key not yet committed, which
    /// signs its own CA certificate and the certificates of its delegated keys. A certification
    /// request is not a certificate and is not recorded.
    /// </para>
    /// <para>
    /// A CRL is judged by <see cref="SignerJournal.JudgeCrlAsync"/>; each serial it leaves out
    /// that the newest journaled CRL lists has to be shown expired by <see cref="UnprovenDropsAsync"/>,
    /// and each that a later revocation fact revokes has to be shown in need of no listing by
    /// <see cref="UnlistedRevocationsAsync"/>. Either refusal is <see cref="SigningRefusalReason.CrlNotContinuous"/>,
    /// which the node answers by merging from the journal and generating the CRL once more. An OCSP response is judged
    /// by <see cref="SignerJournal.JudgeOcspAsync"/> under the key of the CA the signing key
    /// belongs to. With <c>Signer.Journal.Checks: warn</c> what a check finds is logged and
    /// signed.
    /// </para>
    /// </remarks>
    private async Task<(Func<byte[], Task>? Record, SigningRefusedException? Refusal)> JudgeJournalAsync(
        Resolution resolved, byte[] data, SigningContext context, CancellationToken cancellationToken)
    {
        var journal = _journal!;
        var owner = resolved.Owner;
        var pending = resolved.Pending;
        try
        {
            var certificate = pending != null
                ? (SignedDataTypes.CertificationRequestInfo(data) == null ? SignedDataTypes.TbsCertificate(data) : null)
                : owner!.Kind == KeyKind.Ca && context.Purpose is SigningPurpose.Certificate or SigningPurpose.CaCertificateRenewal or SigningPurpose.CaRekey or SigningPurpose.CaCrossCertification ? SignedDataTypes.TbsCertificate(data) : null;
            if (certificate != null)
            {
                journal.EnsureAvailable();
                var signerKey = pending?.PublicKeyDer ?? KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner!.Certificate)).GetDerEncoded();
                var caId = owner?.CaId ?? context.CaId;
                var caCertificate = owner?.Certificate.GetEncoded();
                return (signature => journal.RecordCertificateAsync(caId, signerKey, caCertificate, certificate, data, signature, context), null);
            }

            if (owner is { Kind: KeyKind.Ca } && context.Purpose == SigningPurpose.Crl && SignedDataTypes.TbsCertList(data) is { } crl)
            {
                var caKey = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate)).GetDerEncoded();
                var judgement = await journal.JudgeCrlAsync(caKey, crl);
                var problem = judgement.Refusal;
                if (problem == null && (judgement.Dropped.Count > 0 || judgement.Unlisted.Count > 0))
                {
                    var unproven = judgement.Dropped.Count > 0
                        ? await UnprovenDropsAsync(owner, judgement.Dropped, judgement.Crl!.ThisUpdate, cancellationToken)
                        : new List<string>();
                    var unrecorded = judgement.Unlisted.Count > 0
                        ? await UnlistedRevocationsAsync(owner, judgement.Unlisted, judgement.Crl!.ThisUpdate, cancellationToken)
                        : new List<string>();
                    if (unproven.Count > 0 || unrecorded.Count > 0)
                    {
                        var all = unproven.Concat(unrecorded).ToList();
                        var serials = $"{string.Join(", ", all.Take(5))}{(all.Count > 5 ? ", ..." : string.Empty)}";
                        problem = unrecorded.Count == 0
                            ? $"The CRL leaves out {unproven.Count} serial(s) that the newest CRL the signer journaled for this CA key lists, that were not on hold there "
                              + $"and are not shown to be expired: {serials}. "
                              + "A revocation is not undone by leaving it off a CRL. If the database was taken back, revoke these serials again (a serial can be revoked without its certificate). "
                            : $"The CRL leaves out {all.Count} serial(s) that the signer's journal holds as revoked: "
                              + (unproven.Count > 0 ? $"{unproven.Count} that the newest CRL the signer journaled for this CA key lists, not on hold there and not shown to be expired, and " : string.Empty)
                              + $"{unrecorded.Count} that the node recorded as revoked with the signer after that CRL and that the database does not hold as revoked: {serials}. "
                              + "A revocation is not undone by leaving it off a CRL. The node makes such revocations again from the journal and generates the CRL once more. ";
                        problem += owner.CaId is Guid listed
                            ? $"The whole list: GET /api/v1/admin/authorities/{listed:D}/revoked-serials/missing-from-crl."
                            : "The health answer's journal check counts them.";
                        if (journal.Settings.Enforce)
                            journal.NoteCrlRefused(caKey, owner.CaId, all);
                    }
                }
                if (problem != null)
                {
                    if (journal.Settings.Enforce || judgement.Crl == null)
                        return (null, new SigningRefusedException(SigningRefusalReason.CrlNotContinuous, problem));
                    _logger.LogWarning("Signer journal (checks: warn), CA {CaId}: {Problem} The CRL is signed all the same.", owner.CaId, problem);
                }
                return (signature => journal.RecordCrlAsync(owner.CaId, caKey, owner.Certificate.GetEncoded(), judgement.Crl!, data, signature, context), null);
            }

            if (owner is { Kind: KeyKind.Ca or KeyKind.OcspResponder } && context.Purpose == SigningPurpose.Ocsp
                && SignedDataTypes.OcspResponseData(data) is { } response)
            {
                // A responder answers under the key of its own generation: the CA row's for the
                // active key, the generation's head for a key the CA no longer issues with.
                var caKey = owner.Kind == KeyKind.Ca
                    ? KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate)).GetDerEncoded()
                    : owner.Generation is { State: not CaKeyGenerationEntity.StateActive } generation
                        ? await HeadPublicKeyAsync(generation.HeadCertificateId, cancellationToken)
                        : await CaPublicKeyAsync(owner.CaId, cancellationToken);
                var problem = caKey == null ? null : await journal.JudgeOcspAsync(caKey, response);
                if (problem != null)
                {
                    if (journal.Settings.Enforce)
                        return (null, new SigningRefusedException(SigningRefusalReason.RevokedOnJournaledCrl, problem));
                    _logger.LogWarning("Signer journal (checks: warn), CA {CaId}: {Problem} The response is signed all the same.", owner.CaId, problem);
                }
            }
            return (null, null);
        }
        catch (ModularCA.Journal.JournalUnavailableException ex)
        {
            return (null, new SigningRefusedException(SigningRefusalReason.JournalUnavailable,
                $"The signer's journal cannot take a record, and the signer signs no certificate or CRL it cannot record: {ex.Message}"));
        }
    }

    private readonly ConcurrentDictionary<Guid, (byte[] Spki, DateTime ExpiresAt)> _caKeys = new();

    /// <summary>
    /// The public key (SubjectPublicKeyInfo) of the CA <paramref name="caId"/> names, from its
    /// current certificate row: the key of its active key generation, which the CA row names
    /// (<see cref="SignerKeyGeneration"/>). Its callers ask for the CA of an OCSP responder the CA
    /// row names and for the CA's journaled revocations, both the active key's. Cached like a
    /// classification. Null when the CA or its certificate cannot be read.
    /// </summary>
    private async Task<byte[]?> CaPublicKeyAsync(Guid? caId, CancellationToken cancellationToken)
    {
        if (caId is not Guid id)
            return null;
        if (_caKeys.TryGetValue(id, out var cached) && cached.ExpiresAt > DateTime.UtcNow)
            return cached.Spki;
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var row = await (from ca in db.CertificateAuthorities.AsNoTracking()
                         join cert in db.Certificates.AsNoTracking() on ca.CertificateId equals cert.CertificateId
                         where ca.Id == id
                         select cert).FirstOrDefaultAsync(cancellationToken);
        var parsed = row == null ? null : TryParse(row);
        if (parsed == null)
            return null;
        var spki = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(parsed)).GetDerEncoded();
        _caKeys[id] = (spki, DateTime.UtcNow + ClassificationTtl);
        return spki;
    }

    /// <summary>
    /// Of the serials a CRL leaves out, those that are not shown to be expired at
    /// <paramref name="thisUpdate"/>. A serial is shown expired by its certificate: a row that
    /// carries the serial, whose certificate verifies under this CA's key and whose notAfter is
    /// not after <paramref name="thisUpdate"/>, which is the node's own rule for leaving an
    /// entry off. The signature is what makes the row's word the CA's. A serial revoked with no
    /// certificate has no notAfter; it is taken as expired when its tombstone's
    /// <c>ListedUntil</c> has passed, and that is the node's word alone.
    /// <para>
    /// Rows are found by the serial in the stored form (whole octets) and in the minimal form of
    /// 0.4.5 and earlier, and a certificate row counts only when the serial inside the
    /// certificate is the same number, whatever text the row or the journal index spells it in.
    /// </para>
    /// </summary>
    private async Task<List<string>> UnprovenDropsAsync(CachedOwner owner, IReadOnlyList<string> serials, DateTime thisUpdate, CancellationToken cancellationToken)
    {
        var unproven = new List<string>();
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var caPublicKey = KeyCodec.PublicKeyOf(owner.Certificate);
        foreach (var serial in serials)
        {
            var stored = CertificateUtil.NormalizeSerialForLookup(serial);
            var forms = CertificateUtil.SerialForms(serial).ToArray();
            var proven = false;
            var rows = await db.Certificates.AsNoTracking()
                .Where(c => forms.Contains(c.SerialNumber.ToUpper()))
                .ToListAsync(cancellationToken);
            foreach (var row in rows)
            {
                var certificate = TryParse(row);
                if (certificate == null || !string.Equals(CertificateUtil.FormatSerialNumber(certificate.SerialNumber), stored, StringComparison.Ordinal))
                    continue;
                try
                {
                    SignatureVerification.VerifyCertificate(certificate, caPublicKey);
                }
                catch (Exception ex) when (ex is Org.BouncyCastle.Security.GeneralSecurityException or InvalidOperationException or ArgumentException)
                {
                    continue;
                }
                if (certificate.NotAfter.ToUniversalTime() <= thisUpdate)
                {
                    proven = true;
                    break;
                }
            }
            if (!proven)
            {
                proven = await db.RevokedSerialTombstones.AsNoTracking()
                    .AnyAsync(t => forms.Contains(t.SerialNumber.ToUpper()) && t.ListedUntil <= thisUpdate
                                   && (owner.CaId == null || t.CertificateAuthorityId == owner.CaId), cancellationToken);
            }
            if (!proven)
                unproven.Add(serial);
        }
        return unproven;
    }

    /// <summary>
    /// Of the serials a full CRL leaves out that a revocation fact after the newest journaled CRL
    /// revokes (<see cref="SignerJournal.JudgeCrlAsync"/>), those the database lacks in a form the
    /// merge would make again, so the CRL must list them: exactly those for which the merge would
    /// write something, and no more, so that a CRL refused for one passes once the merge has run.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A serial needs no listing when the CA has a serial revoked with no certificate for it, under
    /// any key; or when it has certificate rows of this key with it and none of them is both not
    /// revoked and still valid at <paramref name="thisUpdate"/> (the database holds the revocation,
    /// or the certificate has expired and is on no CRL); or when it has no such row and the fact is
    /// a hold, which the merge passes over because a serial with no certificate cannot be held.
    /// The merge makes each of the others again: it revokes the row, or records the serial with no
    /// certificate, and the next attempt finds the database holding it. What the database already
    /// holds and the CRL still leaves out is not the journal's to settle.
    /// </para>
    /// <para>
    /// A row is of this key when its certificate verifies under the key, when the CA certificate it
    /// names as its issuer carries the key, or, with no issuer row, when it names the CA by the
    /// name of <paramref name="owner"/>'s certificate: wider than the merge's own scope, so the
    /// merge never revokes a row this does not see. A key that belongs to no CA is never merged,
    /// and its CRL is not held to the facts.
    /// </para>
    /// </remarks>
    private async Task<List<string>> UnlistedRevocationsAsync(CachedOwner owner, IReadOnlyList<UnlistedRevocation> unlisted, DateTime thisUpdate, CancellationToken cancellationToken)
    {
        var demanded = new List<string>();
        if (owner.CaId is not Guid caId)
            return demanded;
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var caPublicKey = KeyCodec.PublicKeyOf(owner.Certificate);
        var caSpki = KeyCodec.SubjectPublicKeyInfoOf(caPublicKey).GetDerEncoded();
        var issuerName = owner.Certificate.SubjectDN.ToString();
        var issuersOfKey = new Dictionary<Guid, bool>();
        foreach (var entry in unlisted)
        {
            var stored = CertificateUtil.NormalizeSerialForLookup(entry.Serial);
            var forms = CertificateUtil.SerialForms(stored).Append("00" + stored).Distinct().ToArray();
            if (await db.RevokedSerialTombstones.AsNoTracking()
                    .AnyAsync(t => forms.Contains(t.SerialNumber.ToUpper()) && t.CertificateAuthorityId == caId, cancellationToken))
                continue;
            var rows = await db.Certificates.AsNoTracking()
                .Where(c => forms.Contains(c.SerialNumber.ToUpper()))
                .ToListAsync(cancellationToken);
            var ofKey = new List<(bool Revoked, DateTime NotAfter)>();
            foreach (var row in rows)
            {
                var certificate = TryParse(row);
                if (certificate != null && !string.Equals(CertificateUtil.FormatSerialNumber(certificate.SerialNumber), stored, StringComparison.Ordinal))
                    continue;
                var notAfter = certificate?.NotAfter.ToUniversalTime() ?? DateTime.SpecifyKind(row.NotAfter, DateTimeKind.Utc);
                if ((certificate != null && VerifiesUnder(certificate, caPublicKey))
                    || (row.IssuerCertificateId is Guid issuer ? await IssuerCarriesKeyAsync(issuer) : string.Equals(row.Issuer, issuerName, StringComparison.Ordinal)))
                    ofKey.Add((row.Revoked, notAfter));
            }
            var needsListing = ofKey.Count > 0 ? ofKey.Any(r => !r.Revoked && r.NotAfter > thisUpdate) : !entry.Hold;
            if (needsListing)
                demanded.Add(entry.Serial);
        }
        return demanded;

        async Task<bool> IssuerCarriesKeyAsync(Guid issuerId)
        {
            if (issuersOfKey.TryGetValue(issuerId, out var known))
                return known;
            var issuerRow = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == issuerId, cancellationToken);
            var parsed = issuerRow == null ? null : TryParse(issuerRow);
            var carries = parsed != null && KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(parsed)).GetDerEncoded().AsSpan().SequenceEqual(caSpki);
            issuersOfKey[issuerId] = carries;
            return carries;
        }

        static bool VerifiesUnder(X509Certificate certificate, Org.BouncyCastle.Crypto.AsymmetricKeyParameter key)
        {
            try
            {
                SignatureVerification.VerifyCertificate(certificate, key);
                return true;
            }
            catch (Exception ex) when (ex is Org.BouncyCastle.Security.GeneralSecurityException or InvalidOperationException or ArgumentException)
            {
                return false;
            }
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// Permitted under <see cref="SigningPurpose.JournalFact"/> only. The fact is checked
    /// against its type, re-encoded and appended with flag bit 0; no key is used and no audit
    /// row is written, since the journal record is the record. A signer that has not unlocked
    /// its keystore opens no journal, whether or not one is configured, and answers
    /// <see cref="SigningRefusalReason.SignerLocked"/>, not that it keeps none: a revocation
    /// asked for meanwhile is refused rather than taken for one on an instance without a journal.
    /// </remarks>
    public async Task<ulong> RecordFactAsync(ushort type, byte[] payload, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(payload);
        ArgumentNullException.ThrowIfNull(context);
        if (context.Purpose != SigningPurpose.JournalFact)
            throw new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A fact is recorded only under a {SigningPurpose.JournalFact} context, not {context.Purpose}.");
        if (_journal == null && !_unlocked)
            throw new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer has not unlocked its keystore.");
        if (_journal == null)
            throw new SigningRefusedException(SigningRefusalReason.OperationUnsupported, "This signer keeps no journal.");
        try
        {
            return (await _journal.RecordFactAsync(type, payload)).Seq;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            throw new SigningRefusedException(SigningRefusalReason.FactNotAccepted, ex.Message);
        }
        catch (ModularCA.Journal.JournalUnavailableException ex)
        {
            throw new SigningRefusedException(SigningRefusalReason.JournalUnavailable, ex.Message);
        }
    }

    /// <inheritdoc />
    public Task<SignerJournalInfo?> JournalInfoAsync(CancellationToken cancellationToken = default)
        => Task.FromResult(_journal?.Info());

    /// <inheritdoc />
    public Task<SignerJournalMissingRevocations?> JournalMissingRevocationsAsync(Guid caId, CancellationToken cancellationToken = default)
        => Task.FromResult(_journal?.MissingRevocations(caId));

    /// <inheritdoc />
    /// <remarks>
    /// The CA's key is the one of its current certificate row. A journal that cannot be opened
    /// is answered as one that is not trusted, with the reason.
    /// </remarks>
    public async Task<SignerJournaledRevocations?> JournaledRevocationsAsync(Guid caId, int skip, int take, CancellationToken cancellationToken = default)
    {
        if (_journal == null)
            return null;
        var spki = await CaPublicKeyAsync(caId, cancellationToken);
        if (spki == null)
            return null;
        try
        {
            return await _journal.JournaledRevocationsAsync(caId, spki, KeyCodec.PublicKey(spki), skip, take);
        }
        catch (ModularCA.Journal.JournalUnavailableException ex)
        {
            return new SignerJournaledRevocations(caId, false, ex.Message, null, null, 0, [], Convert.ToHexStringLower(SHA256.HashData(spki)));
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// The key is one of the CA's when the database attributes it to the CA: its current key, a
    /// key generation of it, or a certificate of its history (<see cref="CaKeyOfIdAsync"/>). A
    /// journal that cannot be opened is answered as one that is not trusted, with the reason.
    /// </remarks>
    public async Task<SignerJournaledRevocations?> JournaledRevocationsOfKeyAsync(Guid caId, string keyId, int skip, int take, CancellationToken cancellationToken = default)
    {
        if (_journal == null || string.IsNullOrWhiteSpace(keyId))
            return null;
        var spki = await CaKeyOfIdAsync(caId, keyId.Trim().ToLowerInvariant(), cancellationToken);
        if (spki == null)
            return null;
        try
        {
            return await _journal.JournaledRevocationsAsync(caId, spki, KeyCodec.PublicKey(spki), skip, take);
        }
        catch (ModularCA.Journal.JournalUnavailableException ex)
        {
            return new SignerJournaledRevocations(caId, false, ex.Message, null, null, 0, [], keyId.Trim().ToLowerInvariant());
        }
    }

    /// <inheritdoc />
    /// <remarks>
    /// The CA is the one the journal's records name, whichever of its keys signed them, so a
    /// certificate signed under a key the CA no longer uses is listed with the rest.
    /// </remarks>
    public async Task<SignerJournaledCertificates?> JournaledCertificatesAsync(Guid caId, SignerJournaledCertificatesQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (_journal == null)
            return null;
        try
        {
            return await _journal.JournaledCertificatesAsync(caId, query);
        }
        catch (ModularCA.Journal.JournalUnavailableException ex)
        {
            throw new SigningRefusedException(SigningRefusalReason.JournalUnavailable, ex.Message);
        }
    }

    /// <summary>Stops the journal in order: its open segment is sealed and takes its sealed name.</summary>
    public async ValueTask DisposeAsync()
    {
        if (_journal != null)
            await _journal.DisposeAsync();
    }

    /// <summary>As <see cref="DisposeAsync"/>, for a container that is disposed synchronously.</summary>
    public void Dispose() => DisposeAsync().AsTask().GetAwaiter().GetResult();

    /// <inheritdoc />
    /// <remarks>
    /// Only a CA key decrypts, and only under <see cref="SigningPurpose.Scep"/> for its own CA:
    /// SCEP clients encrypt the request to the CA (RA) certificate and nothing else in the node
    /// receives an envelope. The envelope is opened here with the key; a PKCS#11 key cannot
    /// open one and is refused as <see cref="SigningRefusalReason.OperationUnsupported"/>, as
    /// the node reported before the signer existed. The audit row carries the hash of the
    /// enveloped bytes. A key in <see cref="KeyRef.SshKeystore"/> decrypts nothing, for any
    /// purpose.
    /// <para>
    /// Decryption is typed, as signing is: the content is returned only when it is a PKCS#10
    /// request whose signature verifies (<see cref="SignedDataTypes.CertificationRequest"/>).
    /// An envelope that does not open and one whose content is anything else are refused alike,
    /// as <see cref="SigningRefusalReason.UntypedData"/> with one message, so a caller cannot
    /// learn which happened. A private key wrapped as CMS content under a CA key never leaves.
    /// </para>
    /// </remarks>
    public async Task<byte[]> DecryptAsync(KeyRef key, byte[] enveloped, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(enveloped);
        ArgumentNullException.ThrowIfNull(context);

        var dataHash = SHA256.HashData(enveloped);
        var (handle, _, _, refusal) = IsSshRef(key)
            ? new Resolution(null, null, null, new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The key {key} is an SSH CA key; it decrypts nothing, for any purpose."))
            : await ResolveAsync(key, context, JudgeDecrypt, RefusePendingDecrypt, cancellationToken);
        if (refusal == null && handle is not SoftwarePrivateKeyHandle)
            refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The key {key} is held by a backend that cannot decrypt; SCEP needs a software CA key.");
        if (refusal != null)
        {
            await RecordAsync("Decrypt", context, key, null, allowed: false, refusal.Message, dataHash, cancellationToken);
            throw refusal;
        }

        byte[]? content;
        try
        {
            content = OpenEnvelope(((SoftwarePrivateKeyHandle)handle!).PrivateKey, enveloped);
        }
        catch (Exception)
        {
            content = null;
        }
        if (content == null || SignedDataTypes.CertificationRequest(content) == null)
        {
            if (content != null)
                CryptographicOperations.ZeroMemory(content);
            refusal = new SigningRefusedException(SigningRefusalReason.UntypedData,
                $"Under {SigningPurpose.Scep} the signer returns only a signed PKCS#10 request from an envelope addressed to the key; this envelope did not open to one.");
            await RecordAsync("Decrypt", context, key, null, allowed: false, refusal.Message, dataHash, cancellationToken);
            throw refusal;
        }

        await RecordAsync("Decrypt", context, key, null, allowed: true, reason: null, dataHash, cancellationToken);
        return content;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Generates a software key and holds it pending under a reference minted here. Nothing is
    /// written to disk until <see cref="CommitKeyAsync"/>. On-device generation is refused: no
    /// path in the node generates a CA key on a PKCS#11 token today, so a labelled key spec has
    /// nothing to be honoured by. The audit row carries the hash of the public key, which the
    /// commit row repeats, so the two can be paired. A spec whose usage is
    /// <see cref="KeySpec.SshUsage"/> is an SSH CA key: it is generated under a ceremony context
    /// at instance scope only, held to a <c>CreateSshCa</c> ceremony or the instance's waiver,
    /// limited to the SSH algorithms (<see cref="JudgeSshKeySpec"/>, <see cref="JudgeSshKey"/>),
    /// and held pending apart from every other key, under a reference in
    /// <see cref="KeyRef.SshKeystore"/>. A spec whose usage is <see cref="KeySpec.RekeyUsage"/> is
    /// the new key of an existing intermediate CA: generated under a ceremony context naming that
    /// CA, held to a <c>RekeyCa</c> ceremony for it (whose algorithm and size it must be) or the
    /// scope's waiver (<see cref="JudgeRekeyKeySpecAsync"/>), and held pending as a key that is
    /// certified only under <see cref="SigningPurpose.CaRekey"/>. Any other usage but
    /// <see cref="KeySpec.X509Usage"/> is refused. In a scope in PQC Only mode a key that is not a
    /// post-quantum signing key is refused (<see cref="JudgePqcOnlyKeyGenerationAsync"/>).
    /// </remarks>
    public async Task<GeneratedKey> GenerateKeyAsync(KeySpec spec, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(context);

        var usage = spec.Usage ?? KeySpec.X509Usage;
        var ssh = string.Equals(usage, KeySpec.SshUsage, StringComparison.Ordinal);
        var rekey = string.Equals(usage, KeySpec.RekeyUsage, StringComparison.Ordinal);
        var refusal = JudgeKeyManagement(context);
        if (refusal == null && !ssh && !rekey && usage != KeySpec.X509Usage)
            refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The signer generates keys for X.509 (no usage), SSH ('{KeySpec.SshUsage}') or a CA re-key ('{KeySpec.RekeyUsage}'), not for usage '{usage}'.");
        if (refusal == null && spec.Label != null)
            refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The signer generates software keys only; a labelled key would be an on-device (PKCS#11) key, which nothing generates yet.");
        if (refusal == null && ssh)
            refusal = JudgeSshKeyManagement(context) ?? JudgeSshKeySpec(spec);
        if (refusal == null && rekey)
            refusal = await JudgeRekeyKeySpecAsync(spec, context, cancellationToken);
        refusal ??= await JudgeCeremonyAsync(context, cancellationToken, licensing: ssh ? SshKeyCeremonies : rekey ? RekeyKeyCeremonies : X509KeyCeremonies);
        refusal ??= await JudgePqcOnlyKeyGenerationAsync(spec, context, ssh, cancellationToken);
        if (refusal != null)
        {
            await RecordAsync("GenerateKey", context, null, null, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        AsymmetricCipherKeyPair keyPair;
        try
        {
            keyPair = KeyAlgorithmPolicy.GenerateKeyPair(spec.Algorithm, spec.SizeOrCurve);
        }
        catch (ArgumentException ex)
        {
            var notAllowed = new SigningRefusedException(SigningRefusalReason.OperationUnsupported, ex.Message);
            await RecordAsync("GenerateKey", context, null, null, allowed: false, notAllowed.Message, null, cancellationToken);
            throw notAllowed;
        }

        if (ssh)
            return await HoldPendingSshKeyAsync(keyPair, context, cancellationToken);

        // Recorded before the key becomes reachable: a signer that fails closed on its audit
        // then holds nothing a caller could name.
        var pending = PendingKey.From(keyPair, context, rekeyOfCaId: rekey ? context.CaId : null);
        await RecordAsync("GenerateKey", context, pending.Ref, null, allowed: true, reason: null, SHA256.HashData(pending.PublicKeyDer), cancellationToken);
        _pending[pending.Ref.CertificateId] = pending;
        return new GeneratedKey(pending.Ref, pending.PublicKeyDer);
    }

    /// <inheritdoc />
    /// <remarks>
    /// Accepts PKCS#8 DER (<see cref="KeyMaterial.Pkcs8"/>) for a certificate row that already
    /// exists and carries the key's public half, which is what a restore or a migration has. The
    /// import is held to the scope of the CA that owns that certificate: a context stating another
    /// scope is <see cref="SigningRefusalReason.TenantMismatch"/>, and that scope's ceremony policy
    /// applies. The pair is persisted and registered at once, so the key serves the policy for its
    /// kind from this call on; the wrapped bytes are zeroed once parsed. Material offered to
    /// <see cref="KeyRef.SshKeystore"/> is an SSH CA key and takes <see cref="ImportSshKeyAsync"/>
    /// instead, which is the only import <see cref="SigningPurpose.SshKeyMigration"/> permits.
    /// Material in the <see cref="KeyMaterial.KeystoreFileAbsent"/> format is a restore saying
    /// that the restored state has no SSH keystore, and takes <see cref="MoveAbsentKeystoreAsideAsync"/>.
    /// </remarks>
    public async Task<KeyRef> ImportKeyAsync(KeyMaterial material, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(material);
        ArgumentNullException.ThrowIfNull(context);

        if (string.Equals(material.Format, KeyMaterial.KeystoreFile, StringComparison.OrdinalIgnoreCase))
            return await ImportKeystoreFileAsync(material, context, cancellationToken);
        if (string.Equals(material.Format, KeyMaterial.KeystoreFileAbsent, StringComparison.OrdinalIgnoreCase))
            return await MoveAbsentKeystoreAsideAsync(material, context, cancellationToken);
        if (string.Equals(material.Keystore, KeyRef.SshKeystore, StringComparison.OrdinalIgnoreCase))
            return await ImportSshKeyAsync(material, context, cancellationToken);

        var key = new KeyRef(material.CertificateId);
        var refusal = JudgeKeyManagement(context);
        if (refusal == null && context.Purpose == SigningPurpose.Infrastructure)
            refusal = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, "Infrastructure keys are generated by the signer, never imported.");
        if (refusal == null && !string.Equals(material.Format, KeyMaterial.Pkcs8, StringComparison.OrdinalIgnoreCase))
            refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"Key material in format '{material.Format}' cannot be imported; the signer accepts '{KeyMaterial.Pkcs8}'.");
        refusal ??= await JudgeCeremonyAsync(context, cancellationToken, material.CertificateId, X509KeyCeremonies);

        AsymmetricKeyParameter? privateKey = null;
        if (refusal == null)
        {
            try
            {
                privateKey = KeyCodec.PrivateKey(material.Wrapped);
            }
            catch (Exception ex)
            {
                refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported, $"The key material could not be parsed: {ex.Message}");
            }
            finally
            {
                CryptographicOperations.ZeroMemory(material.Wrapped);
            }
        }

        X509Certificate? certificate = null;
        if (refusal == null)
        {
            var publicKeyDer = KeyCodec.SubjectPublicKeyInfoOf(KeystoreService.GetPublicFromPrivate(privateKey!)).GetDerEncoded();
            (certificate, refusal) = await MatchCertificateAsync(key, material.CertificateId, publicKeyDer, cancellationToken);
            if (refusal == null && _keystore.GetPrivateKeyFor(certificate!) != null)
                refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                    $"The signer already holds a key for {key}; it is not imported twice.");
        }

        if (refusal != null)
        {
            await RecordAsync("ImportKey", context, key, null, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        var handle = new SoftwarePrivateKeyHandle(privateKey!);
        var publicHash = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate!)).GetDerEncoded());
        await RecordAsync("ImportKey", context, key, null, allowed: true, reason: null, publicHash, cancellationToken);
        Persist(handle, certificate!, key);
        return key;
    }

    /// <inheritdoc />
    /// <remarks>
    /// A key generated for a CA is committed only to a certificate that CA owns, and a key
    /// managed under an infrastructure context only to the OCSP responder, TSA or CMP signer
    /// certificate of the CA and scope the context names (<see cref="JudgeCommitOwnerAsync"/>).
    /// The new key of a re-key is committed only under a ceremony context, licensed by a
    /// <c>RekeyCa</c> ceremony or the scope's waiver, only to the head certificate of its CA's
    /// pending key generation, once its parent certified it; the commit is recorded in the
    /// journal as a key operation (<see cref="RecordRekeyCommitAsync"/>).
    /// A reference in <see cref="KeyRef.SshKeystore"/> is an SSH CA key and takes
    /// <see cref="CommitSshKeyAsync"/>, where <paramref name="certificateId"/> is the
    /// <c>SshCaKeys</c> row id. The two kinds of pending key are held apart, so a key generated
    /// for X.509 is unknown to the SSH commit and an SSH key is unknown to this one.
    /// </remarks>
    public async Task CommitKeyAsync(KeyRef key, Guid certificateId, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(context);

        if (IsSshRef(key))
        {
            await CommitSshKeyAsync(key, certificateId, context, cancellationToken);
            return;
        }

        var committed = new KeyRef(certificateId, key.Keystore);
        // The new key of a re-key is licensed by the RekeyCa ceremony it was generated under, and
        // no other key by one.
        _pending.TryGetValue(key.CertificateId, out var awaiting);
        var rekey = awaiting?.RekeyOfCaId != null;
        var refusal = JudgeKeyManagement(context) ?? await JudgeCeremonyAsync(context, cancellationToken, certificateId, rekey ? RekeyKeyCeremonies : X509KeyCeremonies);
        PendingKey? pending = null;
        if (refusal == null && !_pending.TryGetValue(key.CertificateId, out pending))
            refusal = new SigningRefusedException(SigningRefusalReason.UnknownKey, $"No generated key awaits commit under {key}.");
        if (refusal == null && pending!.RekeyOfCaId != null && context.Purpose != SigningPurpose.Ceremony)
            refusal = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The generated key {key} is the new key of a re-key of CA {pending.RekeyOfCaId}; it is committed only under a ceremony context, not {context.Purpose}.");
        if (refusal == null)
            refusal = HoldPendingToContext(pending!, context, key);

        X509Certificate? certificate = null;
        if (refusal == null)
            (certificate, refusal) = await MatchCertificateAsync(committed, certificateId, pending!.PublicKeyDer, cancellationToken);
        // An infrastructure key is a CA's delegated signer. It is never committed to a CA
        // certificate: that would make a key generated without a ceremony into a CA key.
        if (refusal == null && context.Purpose == SigningPurpose.Infrastructure && certificate!.GetBasicConstraints() != -1)
            refusal = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Certificate {certificateId} is a CA certificate; a key generated under an infrastructure context cannot become a CA key.");
        if (refusal == null)
            refusal = await JudgeCommitOwnerAsync(pending!, certificateId, context, committed, cancellationToken);

        if (refusal != null)
        {
            await RecordAsync("CommitKey", context, committed, null, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        await RecordAsync("CommitKey", context, committed, null, allowed: true, reason: null, SHA256.HashData(pending!.PublicKeyDer), cancellationToken);
        Persist(pending.Handle, certificate!, committed);
        _pending.TryRemove(key.CertificateId, out _);
        if (pending.RekeyOfCaId is Guid rekeyedCa)
            await RecordRekeyCommitAsync(rekeyedCa, pending.PublicKeyDer, context, cancellationToken);
    }

    /// <inheritdoc />
    /// <remarks>
    /// A key leaves as PKCS#12 only under <see cref="SigningPurpose.Export"/>, and only an
    /// end-entity key, to its holder: the key the node wrapped at request time and stored on the
    /// certificate row, before re-download ended, is unwrapped here with the CA key that wrapped
    /// it and re-wrapped as PKCS#12 under the holder's password, beside the chain the caller
    /// supplies. Under <see cref="SigningPurpose.Backup"/> only whole keystore files leave, in
    /// the keystore-file wrap; a PKCS#12 request under Backup is refused whatever the key, so no
    /// CA or infrastructure key is ever re-wrapped under a password the caller chooses. The
    /// context must name its caller, since the export right is a person's, and a PKCS#11 key
    /// never leaves its token. A certificate
    /// with no stored key is refused as <see cref="SigningRefusalReason.UnknownKey"/>, and the
    /// reason says why: since re-download ended, a key the CA generates is delivered once, with
    /// the request that carries it, and is not kept. The audit row carries the hash of the
    /// wrapped bytes that left. A key in <see cref="KeyRef.SshKeystore"/> never leaves as
    /// PKCS#12; that keystore leaves only whole, as the other files do under Backup.
    /// </remarks>
    public async Task<byte[]> ExportKeyAsync(KeyRef key, ExportWrap wrap, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(wrap);
        ArgumentNullException.ThrowIfNull(context);

        if (key.IsKeystoreFile || string.Equals(wrap.Format, ExportWrap.KeystoreFile, StringComparison.OrdinalIgnoreCase))
            return await ExportKeystoreFileAsync(key, wrap, context, cancellationToken);

        var refusal = JudgeExportContext(context, wrap);
        if (refusal == null && IsSshRef(key))
            refusal = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The key {key} is an SSH CA key; it is never exported to a holder, under any purpose.");
        CachedOwner? owner = null;
        if (refusal == null)
        {
            owner = await ClassifyAsync(key.CertificateId, cancellationToken);
            if (owner == null)
                refusal = new SigningRefusedException(SigningRefusalReason.UnknownKey, $"No certificate {key} is known to the signer.");
        }
        if (refusal == null)
            refusal = JudgeExport(owner!, context, key);

        AsymmetricKeyParameter? privateKey = null;
        if (refusal == null)
        {
            (privateKey, refusal) = owner!.Kind == KeyKind.EndEntity
                ? await UnwrapStoredEndEntityKeyAsync(owner, key, cancellationToken)
                : HeldSoftwareKey(owner, key);
        }

        if (refusal != null)
        {
            await RecordAsync("ExportKey", context, key, null, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        var wrapped = WrapAsPkcs12(privateKey!, owner!.Certificate, wrap);
        await RecordAsync("ExportKey", context, key, null, allowed: true, reason: null, SHA256.HashData(wrapped), cancellationToken);
        return wrapped;
    }

    /// <inheritdoc />
    /// <remarks>
    /// A pending key is discarded: it was never written anywhere, so retiring it is the whole
    /// undo of a ceremony that failed after generating it. A committed CA key of a re-key that was
    /// never activated is abandoned (<see cref="AbandonStagedKeyAsync"/>); the committed key of a
    /// CA that a re-key replaced (its generation revocation-only) is retired once its last CRL is
    /// signed (<see cref="RetireCaKeyAsync"/>). Any other committed key cannot be retired; revoking
    /// its certificate is what takes it out of service.
    /// A pending SSH CA key is discarded the same way, by <see cref="RetireSshKeyAsync"/>.
    /// </remarks>
    public async Task RetireKeyAsync(KeyRef key, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(context);

        if (IsSshRef(key))
        {
            await RetireSshKeyAsync(key, context, cancellationToken);
            return;
        }

        var refusal = JudgeKeyManagement(context);
        PendingKey? pending = null;
        if (refusal == null && !_pending.TryGetValue(key.CertificateId, out pending))
        {
            _owners.TryRemove(key.CertificateId, out _);
            var owner = await ClassifyAsync(key.CertificateId, cancellationToken);
            if (owner is { Kind: KeyKind.Ca, Generation.State: CaKeyGenerationEntity.StatePending or CaKeyGenerationEntity.StateStaged }
                && _keystore.GetPrivateKeyFor(owner.Certificate) != null)
            {
                await AbandonStagedKeyAsync(owner, key, context, cancellationToken);
                return;
            }
            if (owner is { Kind: KeyKind.Ca, Generation.State: CaKeyGenerationEntity.StateRevocationOnly or CaKeyGenerationEntity.StateRetired }
                && _keystore.GetPrivateKeyFor(owner.Certificate) != null)
            {
                await RetireCaKeyAsync(owner, key, context, cancellationToken);
                return;
            }
            refusal = owner != null && _keystore.GetPrivateKeyFor(owner.Certificate) != null
                ? new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                    $"The key {key} is committed to its certificate and cannot be retired; revoke the certificate instead.")
                : new SigningRefusedException(SigningRefusalReason.UnknownKey, $"No generated key awaits commit under {key}.");
        }
        if (refusal == null)
            refusal = HoldPendingToContext(pending!, context, key);

        if (refusal != null)
        {
            await RecordAsync("RetireKey", context, key, null, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        _pending.TryRemove(key.CertificateId, out _);
        await RecordAsync("RetireKey", context, key, null, allowed: true, reason: null, SHA256.HashData(pending!.PublicKeyDer), cancellationToken);
    }

    /// <inheritdoc />
    /// <remarks>
    /// The wrapping key is derived, per blob, from the keystore's secondary passphrase and the
    /// keystore key this signer designates (<see cref="ResolveWrappingKey"/>), together
    /// (<see cref="SealedSecretKey"/>): HKDF-SHA256 with a fresh salt, and AES-256-GCM under the
    /// result with the blob's header as associated data. The blob is a version 3 envelope. The
    /// derived key exists only where both exist, which is behind the signer; a node in remote
    /// mode cannot reproduce it, and neither can whoever computes the keystore key from its
    /// certificate. The blob names the key it was derived from, so the designation can change
    /// without re-wrapping anything. A signer that has no secondary passphrase seals the legacy
    /// way, from the keystore key alone, and says so in its log once (<see cref="SealLegacy"/>).
    /// </remarks>
    public Task<byte[]> WrapSecretAsync(SecretKind kind, byte[] secret, SigningContext context, CancellationToken cancellationToken = default)
        => WrapAsync(kind, binding: null, secret, context, cancellationToken);

    /// <inheritdoc />
    /// <remarks>
    /// As <see cref="WrapSecretAsync"/>, with the binding in the associated data and in the key
    /// derivation, so the blob authenticates only as a secret kept in that place.
    /// </remarks>
    public Task<byte[]> WrapBoundSecretAsync(SecretKind kind, string binding, byte[] secret, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(binding);
        return WrapAsync(kind, binding, secret, context, cancellationToken);
    }

    private async Task<byte[]> WrapAsync(SecretKind kind, string? binding, byte[] secret, SigningContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(secret);
        ArgumentNullException.ThrowIfNull(context);

        var refusal = JudgeSecretWrap(context, kind, wrapping: true) ?? JudgeBinding(kind, binding, bound: binding != null);
        byte[]? keyId = null;
        byte[]? material = null;
        byte[]? blob = null;
        if (refusal == null)
            (keyId, material, refusal) = ResolveWrappingKey(null);
        if (refusal == null)
        {
            try
            {
                var passphrase = KeyWrappingPassphrase();
                if (passphrase == null)
                    NoteLegacySeal();
                blob = passphrase == null
                    ? SealLegacy(kind, keyId!, material!, secret, binding)
                    : Seal(kind, keyId!, material!, passphrase, secret, binding);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(material!);
            }
        }

        if (refusal != null)
        {
            await RecordSecretAsync("WrapSecret", context, kind, keyId, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        await RecordSecretAsync("WrapSecret", context, kind, keyId, allowed: true, reason: null, SHA256.HashData(blob!), cancellationToken);
        return blob!;
    }

    /// <inheritdoc />
    /// <remarks>
    /// Everything the unwrap needs comes out of the blob and nothing out of the caller: the kind
    /// the policy is applied to, and the id of the key to derive from. A caller permitted one
    /// kind therefore cannot reach another by asking differently, and because the kind is in the
    /// associated data, a blob relabelled on its way here does not authenticate at all.
    /// </remarks>
    public Task<byte[]> UnwrapSecretAsync(byte[] wrapped, SigningContext context, CancellationToken cancellationToken = default)
        => UnwrapAsync(wrapped, binding: null, context, cancellationToken);

    /// <inheritdoc />
    /// <remarks>
    /// The binding the caller names is compared with the one in the blob before anything is
    /// decrypted, and the one in the blob is authenticated by the decryption. So a blob moved
    /// from the place it was wrapped for is refused, and so is one whose binding was edited.
    /// </remarks>
    public Task<byte[]> UnwrapBoundSecretAsync(byte[] wrapped, string binding, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(binding);
        return UnwrapAsync(wrapped, binding, context, cancellationToken);
    }

    private async Task<byte[]> UnwrapAsync(byte[] wrapped, string? binding, SigningContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(wrapped);
        ArgumentNullException.ThrowIfNull(context);

        var dataHash = SHA256.HashData(wrapped);
        if (!WrappedSecretEnvelope.TryRead(wrapped, out var header))
        {
            var malformed = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The bytes offered are not a wrapped secret this signer recognises.");
            await RecordSecretAsync("UnwrapSecret", context, null, null, allowed: false, malformed.Message, dataHash, cancellationToken);
            throw malformed;
        }

        var refusal = JudgeSecretWrap(context, header.Kind, wrapping: false) ?? JudgeBinding(header.Kind, binding, bound: binding != null);
        if (refusal == null && !string.Equals(header.Binding, binding, StringComparison.Ordinal))
        {
            refusal = new SigningRefusedException(SigningRefusalReason.IntegrityFailure,
                header.Binding == null ? $"The wrapped {header.Kind} is not bound to any place, and it was asked for as one that is."
                : binding == null ? $"The wrapped {header.Kind} is bound to a place, and it was asked for without naming one."
                : $"The wrapped {header.Kind} was wrapped for another place than the one it was read from.");
        }
        byte[]? secret = null;
        if (refusal == null)
            (secret, refusal) = OpenEnvelope(header);

        if (refusal != null)
        {
            await RecordSecretAsync("UnwrapSecret", context, header.Kind, header.KeyId, allowed: false, refusal.Message, dataHash, cancellationToken);
            throw refusal;
        }

        await RecordSecretAsync("UnwrapSecret", context, header.Kind, header.KeyId, allowed: true, reason: null, dataHash, cancellationToken);
        return secret!;
    }

    /// <inheritdoc />
    /// <remarks>
    /// The keys of certificates a CA row names come first, classified as the row says: the keys of
    /// each CA's active key generation, whose head and helper certificates the CA row names. The
    /// keys of the CA's other generations follow (staged, revocation-only, abandoned, retired):
    /// each generation's head as a CA key and its helpers by their kind. Each carries its
    /// generation's number and the state the signer reports for it: the later of the database's
    /// and what the signer itself did (<see cref="ReportedState"/>), so a key the signer activated
    /// before the database recorded it is listed as active. The SSH
    /// CA keys follow, each with kind <see cref="KeyKind.SshCa"/> and a reference in
    /// <see cref="KeyRef.SshKeystore"/> (<see cref="ListSshKeysAsync"/>): only those whose
    /// <c>SshCaKeys</c> row still carries the public key the signer holds for it.
    /// </remarks>
    public async Task<IReadOnlyList<KeyInfo>> ListKeysAsync(SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!_unlocked)
            return Array.Empty<KeyInfo>();

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();

        IQueryable<CertificateAuthorityEntity> cas = db.CertificateAuthorities.AsNoTracking();
        if (context.CaId is Guid caId)
            cas = cas.Where(ca => ca.Id == caId);

        var owners = new Dictionary<Guid, KeyOwner>();
        var listed = new Dictionary<Guid, ListedGeneration>();
        var caRows = await cas.ToListAsync(cancellationToken);
        var generations = await ListedGenerationsAsync(db, caRows.Select(ca => ca.Id).ToList(), cancellationToken);
        foreach (var ca in caRows)
        {
            var active = generations.FirstOrDefault(g => g.CertificateAuthorityId == ca.Id && g.State == CaKeyGenerationEntity.StateActive);
            var activeEntry = active == null ? null : new ListedGeneration(active.Generation, active.State, active.KeyId);
            void Add(Guid? certificateId, KeyKind kind, ListedGeneration? generation)
            {
                if (certificateId is not Guid id || owners.ContainsKey(id)) return;
                owners[id] = new KeyOwner(kind, ca.Id, ca.SpaceId);
                if (generation != null) listed[id] = generation;
            }
            Add(ca.CertificateId, KeyKind.Ca, activeEntry);
            Add(ca.OcspResponderCertificateId, KeyKind.OcspResponder, activeEntry);
            Add(ca.TsaCertificateId, KeyKind.Tsa, activeEntry);
            Add(ca.CmpSigningCertificateId, KeyKind.CmpSigner, activeEntry);
            foreach (var other in generations.Where(g => g.CertificateAuthorityId == ca.Id && g.State != CaKeyGenerationEntity.StateActive))
            {
                var entry = new ListedGeneration(other.Generation, other.State, other.KeyId);
                Add(other.HeadCertificateId, KeyKind.Ca, entry);
                Add(other.OcspResponderCertificateId, KeyKind.OcspResponder, entry);
                Add(other.TsaCertificateId, KeyKind.Tsa, entry);
                Add(other.CmpSigningCertificateId, KeyKind.CmpSigner, entry);
            }
        }
        var keys = new List<KeyInfo>();
        var ids = owners.Keys.ToList();
        var rows = ids.Count == 0
            ? new List<CertificateEntity>()
            : await db.Certificates.AsNoTracking()
                .Where(c => ids.Contains(c.CertificateId))
                .ToListAsync(cancellationToken);

        foreach (var row in rows)
        {
            var cert = TryParse(row);
            if (cert == null) continue;
            var handle = _keystore.GetPrivateKeyFor(cert);
            if (handle == null) continue;
            var owner = owners[row.CertificateId];
            int? number = null;
            string? state = null;
            if (listed.TryGetValue(row.CertificateId, out var generation))
            {
                number = generation.Number;
                state = ReportedState(generation.State, await RecordedStateAsync(generation.KeyId));
            }
            else if (owner.Kind == KeyKind.Ca && KeyIdOf(cert) is { } keyId && (await RecordedStateAsync(keyId)).State is { } recorded)
            {
                state = recorded;
            }
            keys.Add(new KeyInfo(
                new KeyRef(row.CertificateId),
                KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(cert)).GetDerEncoded(),
                owner.Kind, owner.CaId, owner.SpaceId,
                handle is Pkcs11PrivateKeyHandle ? SignerHealth.Pkcs11Backend : SignerHealth.SoftwareBackend,
                number, state));
        }
        keys.AddRange(await ListSshKeysAsync(db, context, cancellationToken));
        return keys;
    }

    /// <inheritdoc />
    public Task<SignerHealth> HealthAsync(CancellationToken cancellationToken = default)
    {
        var count = _unlocked ? _keystore.GetSigners().Count : 0;
        return Task.FromResult(new SignerHealth(_unlocked, count, _backend));
    }

    /// <summary>
    /// Opens a CMS EnvelopedData with the key: every recipient the envelope names is tried,
    /// since the client may address it to more than one certificate, and the first that opens
    /// is the content. Throws <see cref="CmsException"/> when none does.
    /// </summary>
    private static byte[] OpenEnvelope(AsymmetricKeyParameter privateKey, byte[] enveloped)
    {
        var envelopedData = new CmsEnvelopedData(enveloped);
        Exception? last = null;
        foreach (RecipientInformation recipient in envelopedData.GetRecipientInfos().GetRecipients())
        {
            try
            {
                var content = recipient.GetContent(privateKey);
                if (content != null)
                    return content;
            }
            catch (Exception ex)
            {
                last = ex;
            }
        }
        throw new CmsException("No recipient of the envelope could be opened with the key.", last);
    }

    /// <summary>
    /// A resolved key: the handle to use and what the key is, a committed key's classification
    /// or a pending key, or the refusal to record and throw. A refusal carries no handle.
    /// </summary>
    private sealed record Resolution(IPrivateKeyHandle? Handle, CachedOwner? Owner, PendingKey? Pending, SigningRefusedException? Refusal);

    /// <summary>
    /// Resolves the key and judges the context: a pending key with <paramref name="judgePending"/>,
    /// a key the keystore holds with <paramref name="judge"/> over its classification. Returns
    /// the handle to use with the key's classification or pending entry, or the refusal to
    /// record and throw; never both.
    /// </summary>
    private async Task<Resolution> ResolveAsync(
        KeyRef key, SigningContext context,
        Func<CachedOwner, SigningContext, KeyRef, SigningRefusedException?> judge,
        Func<PendingKey, SigningContext, KeyRef, SigningRefusedException?> judgePending,
        CancellationToken cancellationToken)
    {
        if (!_unlocked)
            return new Resolution(null, null, null, new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer has not unlocked its keystore."));

        if (_pending.TryGetValue(key.CertificateId, out var pending))
        {
            var pendingRefusal = judgePending(pending, context, key);
            return pendingRefusal != null ? new Resolution(null, null, null, pendingRefusal) : new Resolution(pending.Handle, null, pending, null);
        }

        var owner = await ClassifyAsync(key.CertificateId, cancellationToken);
        if (owner == null)
            return new Resolution(null, null, null, new SigningRefusedException(SigningRefusalReason.UnknownKey, $"No certificate {key} is known to the signer."));

        var handle = _keystore.GetPrivateKeyFor(owner.Certificate);
        if (handle == null)
            return new Resolution(null, null, null, RefusedHsmKey(owner.Certificate, key)
                ?? new SigningRefusedException(SigningRefusalReason.UnknownKey, $"The signer holds no private key for {key}."));

        var refusal = judge(owner, context, key);
        return refusal != null ? new Resolution(null, null, null, refusal) : new Resolution(handle, owner, null, null);
    }

    /// <summary>
    /// The refusal for a certificate whose PKCS#11 key was refused at load, or null when it was
    /// not: the key under its label was ambiguous, not contained, or not the certificate's key,
    /// so the signer holds none and says why.
    /// </summary>
    private SigningRefusedException? RefusedHsmKey(X509Certificate certificate, KeyRef key)
        => _hsmRefusals.TryGetValue(CertificateKey(certificate), out var refused)
            ? new SigningRefusedException(SigningRefusalReason.CertificateMismatch,
                $"The signer refused the PKCS#11 key labelled '{refused.Label}' for {key} when it loaded: {refused.Reason}")
            : null;

    /// <summary>A certificate's identity for the refusal lookup: the SHA-256 of its encoding, in hex.</summary>
    private static string CertificateKey(X509Certificate certificate)
        => Convert.ToHexString(SHA256.HashData(certificate.GetEncoded()));

    /// <summary>
    /// The signing policy table. A key of a given kind signs for the purposes listed for it, and
    /// only for the CA that owns it; a caller that names a space must name the owning CA's space.
    /// An SSH CA key signs for no purpose. What the bytes may be is judged after this, by
    /// <see cref="JudgeData"/>.
    /// </summary>
    private static SigningRefusedException? JudgeSign(CachedOwner owner, SigningContext context, KeyRef key)
    {
        if (owner.Kind == KeyKind.SshCa)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The SSH CA key {key} signs no raw bytes, for any purpose; SSH certificates are signed only from their fields.");

        var permitted = owner.Kind switch
        {
            KeyKind.Ca => context.Purpose is SigningPurpose.Certificate or SigningPurpose.Crl or SigningPurpose.Ocsp
                                             or SigningPurpose.Scep or SigningPurpose.Cmp or SigningPurpose.CaCertificateRenewal
                                             or SigningPurpose.CaRekey or SigningPurpose.CaCrossCertification,
            KeyKind.OcspResponder => context.Purpose is SigningPurpose.Ocsp,
            KeyKind.Tsa => context.Purpose is SigningPurpose.Tsa,
            KeyKind.CmpSigner => context.Purpose is SigningPurpose.Cmp,
            _ => false,
        };

        if (owner.Kind == KeyKind.Unknown)
            return new SigningRefusedException(SigningRefusalReason.UnknownKeyKind,
                $"Nothing records what kind of key {key} is; it signs nothing.");
        if (!permitted)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A {owner.Kind} key does not sign for purpose {context.Purpose}.");
        return HoldToOwner(owner, context, key) ?? JudgeKeyState(owner, context.Purpose, key);
    }

    /// <summary>
    /// The decryption policy: a CA key opens SCEP envelopes for its own CA, and no other key
    /// opens anything for any purpose.
    /// </summary>
    private static SigningRefusedException? JudgeDecrypt(CachedOwner owner, SigningContext context, KeyRef key)
    {
        if (owner.Kind == KeyKind.Unknown)
            return new SigningRefusedException(SigningRefusalReason.UnknownKeyKind,
                $"Nothing records what kind of key {key} is; it decrypts nothing.");
        if (owner.Kind != KeyKind.Ca || context.Purpose != SigningPurpose.Scep)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A {owner.Kind} key does not decrypt for purpose {context.Purpose}; only a CA key opens SCEP envelopes.");
        return HoldToOwner(owner, context, key) ?? JudgeKeyState(owner, context.Purpose, key);
    }

    /// <summary>
    /// The policy for a key that has no certificate yet: it signs only under the purpose it was
    /// generated under, ceremony or infrastructure, and only for the space and CA (when either was
    /// named) that generated it. It has no kind, so nothing else applies.
    /// </summary>
    private static SigningRefusedException? JudgePending(PendingKey pending, SigningContext context, KeyRef key)
    {
        if (context.Purpose != pending.Purpose)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The generated key {key} signs only under the {pending.Purpose} context that generated it, not {context.Purpose}.");
        return HoldPendingToContext(pending, context, key);
    }

    /// <summary>A pending key decrypts nothing: no client has its certificate to encrypt to.</summary>
    private static SigningRefusedException? RefusePendingDecrypt(PendingKey pending, SigningContext context, KeyRef key)
        => new(SigningRefusalReason.PurposeNotPermitted, $"The generated key {key} has no certificate yet and decrypts nothing.");

    /// <summary>
    /// Typed signing: the bytes must parse as the one structure this key signs for this purpose.
    /// A CA key signs a v3 TBSCertificate under Certificate (<see cref="JudgeCertificate"/>),
    /// a TBSCertList under Crl, an OCSP ResponseData under Ocsp, SCEP signed attributes under
    /// Scep and a CMP ProtectedPart under Cmp; a responder key signs ResponseData, a TSA key
    /// timestamp-token signed attributes, a CMP signer key a ProtectedPart. A pending key is
    /// judged by <see cref="JudgePendingData"/>. Anything else is refused before the key is used.
    /// </summary>
    private SigningRefusedException? JudgeData(Resolution resolved, KeyRef key, SignatureAlgorithm algorithm, byte[] data, SigningContext context)
    {
        if (resolved.Pending is PendingKey pending)
            return JudgePendingData(pending, key, algorithm, data);

        var owner = resolved.Owner!;
        return (owner.Kind, context.Purpose) switch
        {
            (KeyKind.Ca, SigningPurpose.Certificate) => JudgeCertificate(owner, key, algorithm, data),
            // Typed by JudgeCaCertificateRenewalAsync, which reads the CA being renewed.
            (KeyKind.Ca, SigningPurpose.CaCertificateRenewal) => null,
            // Typed by JudgeCaRekeyAsync, which reads the CA being re-keyed.
            (KeyKind.Ca, SigningPurpose.CaRekey) => null,
            // Typed by JudgeCaCrossCertificationAsync, which reads both roots.
            (KeyKind.Ca, SigningPurpose.CaCrossCertification) => null,
            (KeyKind.Ca, SigningPurpose.Crl) => JudgeCrl(owner, algorithm, data),
            (KeyKind.Ca or KeyKind.OcspResponder, SigningPurpose.Ocsp) => JudgeOcspResponse(owner, data),
            (KeyKind.Ca, SigningPurpose.Scep) => SignedDataTypes.SignedAttributes(data, SignedDataTypes.IdData, SignedDataTypes.ScepMessageType) != null
                ? null
                : Untyped(context.Purpose, "the signed attributes of a SCEP pkiMessage: a DER SET carrying content type id-data, a message digest and a SCEP messageType"),
            (KeyKind.Ca or KeyKind.CmpSigner, SigningPurpose.Cmp) => JudgeCmp(algorithm, data),
            (KeyKind.Tsa, SigningPurpose.Tsa) => SignedDataTypes.SignedAttributes(data, SignedDataTypes.IdCtTstInfo, null) != null
                ? null
                : Untyped(context.Purpose, "the signed attributes of a timestamp token: a DER SET carrying content type id-ct-TSTInfo and a message digest"),
            _ => new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, $"A {owner.Kind} key signs no {context.Purpose} structure."),
        };
    }

    /// <summary>
    /// A Composite ML-DSA key (RFC 10073) signs under its own algorithm name and no other, and a
    /// composite algorithm name is signed by a software key of that algorithm and no other: a
    /// classical or ML-DSA key never makes half of a composite signature, and a composite key
    /// never signs as one of its halves. The key handle holds the same rule; judging it here
    /// makes the refusal a recorded <see cref="SigningRefusalReason.AlgorithmMismatch"/>.
    /// </summary>
    private static SigningRefusedException? JudgeCompositeAlgorithm(IPrivateKeyHandle? handle, KeyRef key, SignatureAlgorithm algorithm)
    {
        CompositeMlDsaAlgorithm? named = CompositeMlDsaAlgorithm.FindByName(algorithm.Name);
        CompositeMlDsaAlgorithm? held = handle is SoftwarePrivateKeyHandle { PrivateKey: CompositeMlDsaPrivateKey compositeKey }
            ? compositeKey.Algorithm
            : null;
        if (ReferenceEquals(named, held))
            return null;
        if (held is not null)
            return new SigningRefusedException(SigningRefusalReason.AlgorithmMismatch,
                $"The key {key} is a {held.ProductName} key; it signs with that algorithm only, not {algorithm}.");
        if (handle is Pkcs11PrivateKeyHandle)
            return new SigningRefusedException(SigningRefusalReason.AlgorithmMismatch,
                $"The key {key} is held on a PKCS#11 token, and a Composite ML-DSA key is not supported there; it does not sign {named!.ProductName}.");
        return new SigningRefusedException(SigningRefusalReason.AlgorithmMismatch,
            $"The key {key} is not a {named!.ProductName} key; that algorithm is signed only by a key of it.");
    }

    /// <summary>The refusal for bytes that are not the structure <paramref name="purpose"/> signs.</summary>
    private static SigningRefusedException Untyped(SigningPurpose purpose, string expected)
        => new(SigningRefusalReason.UntypedData, $"Under {purpose} the signer signs {expected}; the bytes offered are not that.");

    /// <summary>
    /// What every certificate the signer signs must be, whoever signs it: v3, signed with the
    /// algorithm the request names, and no CA-only extension unless it asserts <c>cA=TRUE</c>
    /// (a path length, keyCertSign or cRLSign, name constraints). A CA certificate carries no
    /// OCSP-signing EKU. Returns the shape for the issuer-specific rules.
    /// </summary>
    private static SigningRefusedException? JudgeCertificateShape(TbsCertificateStructure tbs, SignatureAlgorithm algorithm, out SignedDataTypes.CertificateShape? shape)
    {
        shape = null;
        if (tbs.VersionNumber == null || !tbs.VersionNumber.HasValue(2))
            return new SigningRefusedException(SigningRefusalReason.UntypedData,
                "The signer signs v3 certificates only; some verifiers treat a v1 or v2 certificate as a CA.");
        if (!SignedDataTypes.SameAlgorithm(tbs.Signature, algorithm))
            return new SigningRefusedException(SigningRefusalReason.AlgorithmMismatch,
                $"The certificate names signature algorithm {tbs.Signature?.Algorithm.Id}, not the {algorithm} the request signs with.");
        try
        {
            shape = SignedDataTypes.Shape(tbs);
        }
        catch (Exception)
        {
            return Untyped(SigningPurpose.Certificate, "a TBSCertificate whose basic constraints, key usage and extended key usage parse");
        }
        if (!shape.IsCa && shape.PathLength != null)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "The certificate carries a path length constraint without cA=TRUE.");
        if (!shape.IsCa && shape.CaKeyUsages)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "The certificate asserts keyCertSign or cRLSign without cA=TRUE; only a CA certificate signs certificates or CRLs.");
        if (!shape.IsCa && shape.NameConstraints)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "The certificate carries name constraints without cA=TRUE.");
        if (shape.IsCa && shape.OcspSigning)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                "A CA certificate does not carry the OCSP-signing EKU.");
        return null;
    }

    /// <summary>
    /// A CA key's certificate. The issuer must be the CA's own subject. A <c>cA=TRUE</c>
    /// certificate is held to the CA's path length, and is signed only for a key this signer
    /// generated under a ceremony context for a new CA and holds pending, not yet certified as
    /// a CA (which the signature then records). An OCSP-signing certificate is signed only for a
    /// delegated key this signer generated for this CA and holds pending. Either for any other
    /// key is <see cref="SigningRefusalReason.EvidenceRequired"/>: a ceremony row is not
    /// evidence here, since the node writes it, and evidence the signer can verify for an
    /// outside key (cross-certification, an external responder) arrives with verified
    /// approvals. Every other certificate is a leaf and is signed as before.
    /// </summary>
    /// <param name="owner">The CA key's classification.</param>
    /// <param name="key">The CA key's reference: its certificate, which a generated key it certifies as a CA records as its certifier.</param>
    /// <param name="algorithm">The algorithm the request signs with.</param>
    /// <param name="data">The TBSCertificate.</param>
    private SigningRefusedException? JudgeCertificate(CachedOwner owner, KeyRef key, SignatureAlgorithm algorithm, byte[] data)
    {
        var tbs = SignedDataTypes.TbsCertificate(data);
        if (tbs == null)
            return Untyped(SigningPurpose.Certificate, "a DER TBSCertificate");
        var refusal = JudgeCertificateShape(tbs, algorithm, out var shape);
        if (refusal != null)
            return refusal;
        if (!tbs.Issuer.Equivalent(owner.Certificate.SubjectDN, true))
            return new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                $"The certificate names issuer '{tbs.Issuer}', not '{owner.Certificate.SubjectDN}', the CA whose key would sign it.");

        // A key a re-key replaced certifies one thing: an OCSP responder of its own CA, generated
        // by this signer and still uncommitted (checked below), so it can keep answering for what it issued.
        if (owner.AppliedState == CaKeyGenerationEntity.StateRevocationOnly && (shape!.IsCa || !shape.OcspSigning))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The key {key} of CA {owner.CaId} was replaced by a re-key and is revocation-only: it signs CRLs, OCSP answers and its OCSP responder's certificate for what it issued, and no {(shape!.IsCa ? "CA" : "other")} certificate. Issue from the CA's active key.");

        if (shape!.IsCa)
        {
            var issuerPathLength = owner.Certificate.GetBasicConstraints();
            if (issuerPathLength >= 0 && issuerPathLength != int.MaxValue
                && (issuerPathLength == 0 || shape.PathLength == null || shape.PathLength.IntValue >= issuerPathLength))
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"CA {owner.CaId} has a path length of {issuerPathLength}; a CA certificate it signs must carry a path length below it.");

            var subject = FindPending(shape.SubjectPublicKeyInfo);
            if (subject is not { MayBecomeCa: true })
                return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                    "A cA=TRUE certificate is signed only for a key this signer generated under a ceremony for a new CA and still holds uncommitted; the subject key of this certificate is not one.");
            if (subject.RekeyOfCaId != null)
                return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                    $"The generated key {subject.Ref} is the new key of a re-key of CA {subject.RekeyOfCaId}; its certificate is signed only under {SigningPurpose.CaRekey}, which holds it to that CA's subject and extensions.");
            return subject.TryCertify(tbs.Subject, key.CertificateId)
                ? null
                : new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                    $"The generated key {subject.Ref} is already certified as a CA; a key is certified as a CA once.");
        }

        if (shape.OcspSigning)
        {
            var subject = FindPending(shape.SubjectPublicKeyInfo);
            if (subject is not { MayBecomeCa: false } || subject.CaId != owner.CaId)
                return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                    $"An OCSP-signing certificate is signed only for a delegated key this signer generated for CA {owner.CaId} and still holds uncommitted; the subject key of this certificate is not one.");
        }
        return null;
    }

    /// <summary>A CA key's CRL: a TBSCertList, signed with the algorithm requested, naming the CA as its issuer.</summary>
    private static SigningRefusedException? JudgeCrl(CachedOwner owner, SignatureAlgorithm algorithm, byte[] data)
    {
        var tbs = SignedDataTypes.TbsCertList(data);
        if (tbs == null)
            return Untyped(SigningPurpose.Crl, "a DER TBSCertList");
        if (!SignedDataTypes.SameAlgorithm(tbs.Signature, algorithm))
            return new SigningRefusedException(SigningRefusalReason.AlgorithmMismatch,
                $"The CRL names signature algorithm {tbs.Signature?.Algorithm.Id}, not the {algorithm} the request signs with.");
        if (!tbs.Issuer.Equivalent(owner.Certificate.SubjectDN, true))
            return new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                $"The CRL names issuer '{tbs.Issuer}', not '{owner.Certificate.SubjectDN}', the CA whose key would sign it.");
        return null;
    }

    /// <summary>
    /// An OCSP response from a CA key or its delegated responder: a ResponseData whose responder
    /// id is the signing key's own certificate, by name or by key hash.
    /// </summary>
    private static SigningRefusedException? JudgeOcspResponse(CachedOwner owner, byte[] data)
    {
        var response = SignedDataTypes.OcspResponseData(data);
        if (response == null)
            return Untyped(SigningPurpose.Ocsp, "a DER OCSP ResponseData");
        var responder = response.ResponderID;
        bool matches;
        if (responder.Name is X509Name name)
            matches = name.Equivalent(owner.Certificate.SubjectDN, true);
        else
            matches = responder.GetKeyHash() is byte[] hash
                && hash.AsSpan().SequenceEqual(SignedDataTypes.ResponderKeyHash(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate))));
        return matches
            ? null
            : new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                $"The OCSP response names a responder other than '{owner.Certificate.SubjectDN}', whose key would sign it.");
    }

    /// <summary>A CMP protection signature: a ProtectedPart whose header names the algorithm requested.</summary>
    private static SigningRefusedException? JudgeCmp(SignatureAlgorithm algorithm, byte[] data)
    {
        var part = SignedDataTypes.CmpProtectedPart(data);
        if (part == null)
            return Untyped(SigningPurpose.Cmp, "a DER CMP ProtectedPart (PKIHeader and PKIBody)");
        if (!SignedDataTypes.SameAlgorithm(part.Header.ProtectionAlg, algorithm))
            return new SigningRefusedException(SigningRefusalReason.AlgorithmMismatch,
                $"The CMP header names protection algorithm {part.Header.ProtectionAlg?.Algorithm.Id}, not the {algorithm} the request signs with.");
        return null;
    }

    /// <summary>
    /// What a pending key signs, under the context that generated it. Any pending key signs a
    /// certification request for its own public key. The new key of a re-key signs at most the
    /// self-signed certificate of a root over it, judged by <see cref="JudgeRekeyKeyCertificateAsync"/>.
    /// A key that may become a CA also signs its
    /// own self-signed <c>cA=TRUE</c> certificate, once, which records it as certified; once
    /// certified, by itself or a parent, it signs the non-CA certificates of the keys the signer
    /// generated under the same ceremony and scope, with its certified subject as the issuer.
    /// Nothing else.
    /// </summary>
    private SigningRefusedException? JudgePendingData(PendingKey pending, KeyRef key, SignatureAlgorithm algorithm, byte[] data)
    {
        if (SignedDataTypes.CertificationRequestInfo(data) is { } request)
        {
            return SignedDataTypes.Spki(request.SubjectPublicKeyInfo).AsSpan().SequenceEqual(pending.PublicKeyDer)
                ? null
                : new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"The generated key {key} signs a certification request for its own public key only.");
        }

        var tbs = SignedDataTypes.TbsCertificate(data);
        if (tbs == null)
            return Untyped(pending.Purpose, "a certification request for the generated key, or a certificate of the CA it is being created for");
        if (pending.RekeyOfCaId != null)
            return null; // judged by JudgeRekeyKeyCertificateAsync, which reads the CA being re-keyed
        var refusal = JudgeCertificateShape(tbs, algorithm, out var shape);
        if (refusal != null)
            return refusal;

        if (shape!.SubjectPublicKeyInfo.AsSpan().SequenceEqual(pending.PublicKeyDer))
        {
            if (!pending.MayBecomeCa)
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"The generated key {key} is a delegated key; it does not certify itself.");
            if (!shape.IsCa)
                return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                    $"The generated key {key} self-signs only its own CA certificate.");
            if (!tbs.Issuer.Equivalent(tbs.Subject, true))
                return new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                    "A self-signed certificate names its subject as its issuer.");
            return pending.TryCertify(tbs.Subject)
                ? null
                : new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                    $"The generated key {key} is already certified as a CA; a key is certified as a CA once.");
        }

        if (!pending.MayBecomeCa || pending.CertifiedSubject is not X509Name certified)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The generated key {key} signs another key's certificate only once it is itself certified as a CA.");
        if (!tbs.Issuer.Equivalent(certified, true))
            return new SigningRefusedException(SigningRefusalReason.IssuerMismatch,
                $"The certificate names issuer '{tbs.Issuer}', not '{certified}', the CA the generated key {key} was certified as.");
        if (shape.IsCa)
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                "A CA that is not yet committed certifies no other CA.");
        var subject = FindPending(shape.SubjectPublicKeyInfo);
        if (subject == null || subject.Purpose != SigningPurpose.Ceremony || subject.MayBecomeCa
            || subject.SpaceId != pending.SpaceId || subject.InstanceScope != pending.InstanceScope || subject.CeremonyId != pending.CeremonyId)
            return new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A CA being created certifies only the delegated keys the signer generated under the same ceremony and scope; the subject key of this certificate is not one.");
        return null;
    }

    /// <summary>The pending key with this DER SubjectPublicKeyInfo, or null.</summary>
    private PendingKey? FindPending(byte[] spki)
    {
        foreach (var pending in _pending.Values)
            if (pending.PublicKeyDer.AsSpan().SequenceEqual(spki))
                return pending;
        return null;
    }

    /// <summary>
    /// The rule every key-management operation shares: generation, import, commit and retire
    /// happen only under a ceremony or infrastructure context, and never while locked.
    /// <see cref="SigningPurpose.Bootstrap"/> manages no key: it would be held to no ceremony, so
    /// it moves only whole keystore files (<see cref="JudgeKeystoreFile"/>). The one key operation
    /// outside it is the import of an SSH CA key under <see cref="SigningPurpose.SshKeyMigration"/>,
    /// which <see cref="ImportSshKeyAsync"/> judges on its own; that purpose is refused here.
    /// </summary>
    private SigningRefusedException? JudgeKeyManagement(SigningContext context)
    {
        if (!_unlocked)
            return new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer has not unlocked its keystore.");
        if (context.Purpose is not (SigningPurpose.Ceremony or SigningPurpose.Infrastructure))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Keys are generated, imported, committed and retired only under a ceremony or infrastructure context, not {context.Purpose}.");
        return null;
    }

    /// <summary>The ceremony operation types that manage a CA key; no other ceremony licenses a key operation.</summary>
    private static readonly HashSet<string> KeyManagementCeremonies = new(StringComparer.Ordinal)
    {
        "CreateRootCA", "CreateIntermediateCA", "CreateSshCa", RekeyCaCeremonyParameters.OperationType, RetireCaKeyCeremonyParameters.OperationType,
    };

    /// <summary>The ceremonies that license a key of an X.509 CA. A <c>CreateSshCa</c> ceremony is not one.</summary>
    private static readonly HashSet<string> X509KeyCeremonies = new(StringComparer.Ordinal) { "CreateRootCA", "CreateIntermediateCA" };

    /// <summary>The one ceremony that licenses an SSH CA key. An X.509 CA ceremony does not.</summary>
    private static readonly HashSet<string> SshKeyCeremonies = new(StringComparer.Ordinal) { "CreateSshCa" };

    /// <summary>
    /// Holds a <see cref="SigningPurpose.Ceremony"/> context to a scope, then to the ceremony it
    /// names or to that scope's policy. The scope is the one the context states (a space, or
    /// <see cref="SigningContext.InstanceScope"/>), then the scope of the CA it names, then, with
    /// <paramref name="boundCertificateId"/>, the scope of the CA that owns that certificate; any
    /// two that disagree are <see cref="SigningRefusalReason.TenantMismatch"/>, and the owning CA's
    /// scope is the one whose policy applies. A CA not yet committed (one being created) is
    /// passed over when the context states its scope; a soft-deleted CA is not, and is held to its
    /// scope like any other. A context with no scope from any of these,
    /// or that states a space and the instance at once, is
    /// <see cref="SigningRefusalReason.ContextRequired"/>; a missing space is never the instance.
    /// A named ceremony must exist, be approved and unexpired, manage a key, be one of
    /// <paramref name="licensing"/> (an X.509 CA ceremony licenses no SSH key and
    /// <c>CreateSshCa</c> no X.509 key), name exactly this
    /// scope (null equals null), and target no other CA than the context names; anything else is
    /// <see cref="SigningRefusalReason.CeremonyNotApproved"/>. With no ceremony named,
    /// <see cref="JudgeCeremonyRequirementAsync"/> applies the scope's policy. Generation,
    /// import and commit are held to this; retiring a pending key is the undo of a failed
    /// ceremony and is not. An <see cref="SigningPurpose.Infrastructure"/> context is not held to
    /// it: its keys never become CA keys, and <see cref="JudgeCommitOwnerAsync"/> holds their
    /// commit to the CA whose delegated certificate they are bound to.
    /// </summary>
    private async Task<SigningRefusedException?> JudgeCeremonyAsync(SigningContext context, CancellationToken cancellationToken, Guid? boundCertificateId = null, HashSet<string>? licensing = null)
    {
        licensing ??= X509KeyCeremonies;
        if (context.Purpose != SigningPurpose.Ceremony)
            return null;
        if (context.InstanceScope && context.SpaceId != null)
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                $"The ceremony context states both the instance and space {context.SpaceId}; it names one scope.");

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();

        var stated = context.InstanceScope || context.SpaceId != null;
        var scopeSpace = context.SpaceId;
        if (context.CaId is Guid caId)
        {
            var ca = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                .Where(c => c.Id == caId)
                .Select(c => new { c.SpaceId })
                .FirstOrDefaultAsync(cancellationToken);
            if (ca == null && !stated)
                return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                    $"The context names CA {caId}, which the signer does not know, so the scope whose ceremony policy applies cannot be resolved.");
            if (ca != null)
            {
                if (stated && ca.SpaceId != scopeSpace)
                    return new SigningRefusedException(SigningRefusalReason.TenantMismatch,
                        $"CA {caId} belongs to {DescribeScope(ca.SpaceId)}, not {DescribeScope(scopeSpace)}.");
                (stated, scopeSpace) = (true, ca.SpaceId);
            }
        }
        if (boundCertificateId is Guid certificateId)
        {
            var owner = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
                .Where(c => c.CertificateId == certificateId || c.OcspResponderCertificateId == certificateId
                         || c.TsaCertificateId == certificateId || c.CmpSigningCertificateId == certificateId)
                .Select(c => new { c.Id, c.SpaceId })
                .FirstOrDefaultAsync(cancellationToken);
            if (owner != null)
            {
                if (stated && owner.SpaceId != scopeSpace)
                    return new SigningRefusedException(SigningRefusalReason.TenantMismatch,
                        $"Certificate {certificateId} belongs to CA {owner.Id} of {DescribeScope(owner.SpaceId)}, not {DescribeScope(scopeSpace)}; the owning CA's ceremony policy applies.");
                (stated, scopeSpace) = (true, owner.SpaceId);
            }
        }
        if (!stated)
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "Key management under a ceremony context states its scope, a space or the instance, or names the CA it is for; a context naming none cannot be held to a ceremony policy.");

        if (context.CeremonyId is not Guid ceremonyId)
            return await JudgeCeremonyRequirementAsync(db, scopeSpace, cancellationToken);

        var ceremony = await db.KeyCeremonies.AsNoTracking().FirstOrDefaultAsync(c => c.Id == ceremonyId, cancellationToken);
        if (ceremony == null)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"No ceremony {ceremonyId} exists; the signer manages keys under a ceremony it can verify.");
        if (!string.Equals(ceremony.Status, "Approved", StringComparison.Ordinal))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} is {ceremony.Status}, not Approved.");
        if (ceremony.ExpiresAt <= DateTime.UtcNow)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} expired at {ceremony.ExpiresAt:O}; its approval no longer stands.");
        if (!KeyManagementCeremonies.Contains(ceremony.OperationType))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} is a {ceremony.OperationType} ceremony, which manages no key.");
        if (!licensing.Contains(ceremony.OperationType))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} is a {ceremony.OperationType} ceremony; this key operation is licensed only by {string.Join(" or ", licensing.Order(StringComparer.Ordinal))}.");
        if (ceremony.SpaceId != scopeSpace)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} was approved for {DescribeScope(ceremony.SpaceId)}, not {DescribeScope(scopeSpace)}.");
        if (context.CaId != null && Guid.TryParse(ceremony.TargetEntityId, out var target) && target != Guid.Empty && target != context.CaId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} targets CA {target}, not CA {context.CaId}.");
        return null;
    }

    /// <summary>"the instance", or "space &lt;id&gt;", for refusal messages.</summary>
    private static string DescribeScope(Guid? spaceId) => spaceId == null ? "the instance" : $"space {spaceId}";

    /// <summary>
    /// Holds a ceremony context that names no ceremony to the policy of the scope
    /// <see cref="JudgeCeremonyAsync"/> resolved, read through <see cref="EffectivePolicyResolver"/>.
    /// A scope whose <c>RequireKeyCeremony</c> is set gets no key without a ceremony, and neither
    /// does a space the signer cannot find, since no waiver can be verified for it; both are
    /// <see cref="SigningRefusalReason.CeremonyRequired"/>.
    /// </summary>
    private static async Task<SigningRefusedException?> JudgeCeremonyRequirementAsync(ModularCADbContext db, Guid? scopeSpace, CancellationToken cancellationToken)
    {
        var policy = await new EffectivePolicyResolver(db).ResolveAsync(scopeSpace, cancellationToken);
        if (!policy.Found)
            return new SigningRefusedException(SigningRefusalReason.CeremonyRequired,
                $"No space {scopeSpace} is known to the signer; a key is managed for it only under a ceremony the signer can verify.");
        if (policy.RequireKeyCeremony)
            return new SigningRefusedException(SigningRefusalReason.CeremonyRequired,
                policy.SpaceId == null
                    ? "The instance requires a key ceremony and the context names none."
                    : $"Space {policy.SpaceId} requires a key ceremony and the context names none.");
        return null;
    }

    /// <summary>
    /// What a purpose may wrap. One row per purpose: a purpose that is not here wraps nothing.
    /// A backup wraps the configuration secrets its archive carries; the ACME purpose seals an
    /// external account binding key when it is created and when an older one is sealed at start.
    /// </summary>
    private static readonly IReadOnlyDictionary<SigningPurpose, SecretKind> WrapRights =
        new Dictionary<SigningPurpose, SecretKind>
        {
            [SigningPurpose.Cmp] = SecretKind.CmpSharedSecret,
            [SigningPurpose.Certificate] = SecretKind.HeldPrivateKey,
            [SigningPurpose.Backup] = SecretKind.BackupConfigSecret,
            [SigningPurpose.Configuration] = SecretKind.SettingSecret,
            [SigningPurpose.AcmeExternalAccount] = SecretKind.AcmeEabKey,
        };

    /// <summary>
    /// What a purpose may unwrap, which is deliberately not what it may wrap: the issuance path
    /// that wraps a requester's held key has no right to read one back, and reading one back is
    /// the export right, which is a person's. A backup's configuration secrets are read back
    /// only by a restore, never by the backup that wrapped them.
    /// <see cref="SecretKind.KerberosRealmKey"/> appears in neither table, so nothing wraps or
    /// unwraps it until the caching question the design document raises is answered.
    /// </summary>
    private static readonly IReadOnlyDictionary<SigningPurpose, SecretKind> UnwrapRights =
        new Dictionary<SigningPurpose, SecretKind>
        {
            [SigningPurpose.Cmp] = SecretKind.CmpSharedSecret,
            [SigningPurpose.Export] = SecretKind.HeldPrivateKey,
            [SigningPurpose.Restore] = SecretKind.BackupConfigSecret,
            // The settings store both keeps a secret setting and reads it back to use it.
            [SigningPurpose.Configuration] = SecretKind.SettingSecret,
            // New-account opens the key to verify the binding a client presents.
            [SigningPurpose.AcmeExternalAccount] = SecretKind.AcmeEabKey,
        };

    /// <summary>
    /// Kinds that are always kept in a named place and so are only ever wrapped bound to it: a
    /// secret setting to its key, an ACME account key to its row. A kind that is not here is
    /// wrapped without a binding, as it was before bindings existed.
    /// </summary>
    private static readonly IReadOnlySet<SecretKind> BoundKinds = new HashSet<SecretKind> { SecretKind.SettingSecret, SecretKind.AcmeEabKey };

    /// <summary>
    /// Whether <paramref name="kind"/> may be wrapped or unwrapped with, or without, a binding:
    /// a bound kind needs one, an unbound kind takes none, and a binding has to be well formed.
    /// </summary>
    private static SigningRefusedException? JudgeBinding(SecretKind kind, string? binding, bool bound)
    {
        if (bound != BoundKinds.Contains(kind))
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                bound ? $"A {kind} is not kept in a named place and is wrapped without a binding."
                    : $"A {kind} is wrapped for the place it is kept in; none was named.");
        if (bound && WrappedSecretEnvelope.BindingProblem(binding) is { } problem)
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported, problem);
        return null;
    }

    /// <summary>
    /// The wrap policy: the signer is unlocked, the context names a caller, and the purpose is
    /// one the kind permits for this direction. Nothing is held to a CA or a space, because the
    /// wrapping key belongs to the signer and not to any CA, so there is no owner to hold it to;
    /// the context still names them and the audit still records them.
    /// </summary>
    private SigningRefusedException? JudgeSecretWrap(SigningContext context, SecretKind kind, bool wrapping)
    {
        if (!_unlocked)
            return new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer has not unlocked its keystore.");
        if (string.IsNullOrWhiteSpace(context.Caller))
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "A secret is wrapped and unwrapped for a named caller; a context with no caller gets neither.");

        var rights = wrapping ? WrapRights : UnwrapRights;
        if (!rights.TryGetValue(context.Purpose, out var permitted) || permitted != kind)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A {context.Purpose} context does not {(wrapping ? "wrap" : "unwrap")} a {kind}.");
        return null;
    }

    /// <summary>
    /// The key a wrapping key is derived from, and the material to derive it with. With
    /// <paramref name="requiredKeyId"/> null this is the key the signer designates for new
    /// wraps: the one whose SPKI is pinned for the default keystore, which is the same key
    /// <see cref="ISignerKeyPersistence"/> re-signs the keystore files with, falling back to the
    /// first signer the registry holds when no pin resolves. With a key id it is that key and no
    /// other, which is what lets an old blob outlive a rotation. The material is the key's PKCS#8
    /// encoding; the caller zeroes it. A key on a PKCS#11 token cannot serve, since the token
    /// does not hand the material out.
    /// </summary>
    private (byte[]? KeyId, byte[]? Material, SigningRefusedException? Refusal) ResolveWrappingKey(byte[]? requiredKeyId)
    {
        var signers = _keystore.GetSigners();
        if (signers.Count == 0)
            return (null, null, new SigningRefusedException(SigningRefusalReason.UnknownKey,
                "The signer holds no key to derive a wrapping key from."));

        CertificateAuthorityIdentity? chosen = null;
        if (requiredKeyId != null)
        {
            foreach (var candidate in signers)
            {
                if (SpkiDigest(candidate.PublicCertificate) is byte[] digest && digest.AsSpan().SequenceEqual(requiredKeyId))
                {
                    chosen = candidate;
                    break;
                }
            }
            if (chosen == null)
                return (null, null, new SigningRefusedException(SigningRefusalReason.UnknownKey,
                    $"The signer holds no key {WrappedSecretEnvelope.KeyIdText(requiredKeyId)}; the secret was wrapped under a key this keystore does not have."));
        }
        else
        {
            string? pinned = null;
            try
            {
                using var scope = _scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
                pinned = KeystoreService.GetPinnedSignerSpki(db, KeyRef.DefaultKeystore);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Signer: the pinned signer for {Keystore} could not be read; the first registered signer wraps.", KeyRef.DefaultKeystore);
            }

            if (pinned != null)
            {
                foreach (var candidate in signers)
                {
                    if (string.Equals(KeystoreService.ComputeSpkiSha256Hex(candidate.PublicCertificate), pinned, StringComparison.OrdinalIgnoreCase))
                    {
                        chosen = candidate;
                        break;
                    }
                }
            }
            chosen ??= signers[0];
        }

        var keyId = SpkiDigest(chosen.PublicCertificate);
        if (keyId == null)
            return (null, null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The designated wrapping key's public half cannot be encoded, so it cannot identify a wrapped secret."));

        var handle = _keystore.GetPrivateKeyFor(chosen.PublicCertificate);
        if (handle == null)
            return (keyId, null, new SigningRefusedException(SigningRefusalReason.UnknownKey,
                $"The signer holds no private key for the wrapping key {WrappedSecretEnvelope.KeyIdText(keyId)}."));
        if (handle is not SoftwarePrivateKeyHandle software)
            return (keyId, null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The designated wrapping key is held on a PKCS#11 token, which does not hand out the material a derived wrapping key needs."));

        return (keyId, KeyCodec.PrivateKeyInfoOf(software.PrivateKey).GetDerEncoded(), null);
    }

    /// <summary>SHA-256 over the DER-encoded SubjectPublicKeyInfo of a certificate, or null when it cannot be encoded.</summary>
    private static byte[]? SpkiDigest(X509Certificate certificate)
    {
        try
        {
            return SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(certificate)).GetDerEncoded());
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// The legacy seal, versions 1 and 2, for a signer that has no secondary passphrase:
    /// HKDF-SHA256 over the keystore key's PKCS#8 encoding with a fresh 32-byte salt and the
    /// kind and key id as info, then AES-256-GCM under it with the blob's header as associated
    /// data. The derived key is zeroed before the blob is returned. Whoever can compute the
    /// keystore key from its certificate can derive this key; <see cref="Seal"/> is the one that
    /// also needs the passphrase.
    /// </summary>
    private static byte[] SealLegacy(SecretKind kind, byte[] keyId, byte[] material, byte[] secret, string? binding)
    {
        var salt = RandomNumberGenerator.GetBytes(WrappedSecretEnvelope.SaltLength);
        var nonce = RandomNumberGenerator.GetBytes(WrappedSecretEnvelope.NonceLength);
        var aad = binding == null
            ? WrappedSecretEnvelope.AssociatedData(kind, keyId)
            : WrappedSecretEnvelope.AssociatedData(kind, keyId, binding);
        var info = binding == null
            ? WrappedSecretEnvelope.DerivationInfo(kind, keyId)
            : WrappedSecretEnvelope.DerivationInfo(kind, keyId, binding);
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, material, 32, salt, info);
        try
        {
            var ciphertext = new byte[secret.Length];
            var tag = new byte[WrappedSecretEnvelope.TagLength];
            using var gcm = new AesGcm(key, WrappedSecretEnvelope.TagLength);
            gcm.Encrypt(nonce, secret, ciphertext, tag, aad);
            return binding == null
                ? WrappedSecretEnvelope.Build(kind, keyId, salt, nonce, ciphertext, tag)
                : WrappedSecretEnvelope.Build(kind, keyId, binding, salt, nonce, ciphertext, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// The legacy read path, for a version 1 or version 2 blob: re-derives the wrapping key
    /// from the keystore key's PKCS#8 encoding and the blob's own salt, and decrypts. Throws
    /// <see cref="CryptographicException"/> when the blob does not authenticate, which is every
    /// case where the key, the header or the ciphertext is not the one that was sealed.
    /// </summary>
    private static byte[] OpenLegacy(WrappedSecretHeader header, byte[] material)
    {
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, material, 32, header.Salt,
            header.Binding == null
                ? WrappedSecretEnvelope.DerivationInfo(header.Kind, header.KeyId)
                : WrappedSecretEnvelope.DerivationInfo(header.Kind, header.KeyId, header.Binding));
        try
        {
            var secret = new byte[header.Ciphertext.Length];
            using var gcm = new AesGcm(key, WrappedSecretEnvelope.TagLength);
            gcm.Decrypt(header.Nonce, header.Ciphertext, header.Tag, secret, header.AssociatedData);
            return secret;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Records a wrap or an unwrap. The hash is of the wrapped blob in both directions and never
    /// of the secret, which would make the audit a verification oracle for what it is protecting.
    /// </summary>
    private Task RecordSecretAsync(string operation, SigningContext context, SecretKind? kind, byte[]? keyId,
        bool allowed, string? reason, byte[]? dataHash, CancellationToken cancellationToken)
        => RecordAsync(operation, context, null, null, allowed, reason, dataHash, cancellationToken,
            kind, keyId == null ? null : WrappedSecretEnvelope.KeyIdText(keyId));

    /// <summary>
    /// The backup wrap: the keystore file the reference names, byte for byte as the persistence
    /// keeps it, encrypted under the keystore passphrases and signed by the pinned signer. It
    /// hands out no usable key, so it is allowed while locked; it is allowed under Backup only,
    /// to a named caller, and only for a reference to a whole keystore in the keystore-file
    /// wrap. The audit row names the keystore and carries the hash of the bytes that left.
    /// </summary>
    private async Task<byte[]> ExportKeystoreFileAsync(KeyRef key, ExportWrap wrap, SigningContext context, CancellationToken cancellationToken)
    {
        var refusal = JudgeKeystoreFile(context, key, wrap.Format, ExportWrap.KeystoreFile, SigningPurpose.Backup);
        byte[]? bytes = null;
        if (refusal == null)
        {
            try
            {
                bytes = _persistence.ReadKeystoreFile(key.Keystore);
            }
            // A host that has never held a keystore has no keystore directory either.
            catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
            {
                refusal = new SigningRefusedException(SigningRefusalReason.UnknownKey, $"The signer keeps no keystore file named '{key.Keystore}'.");
            }
            catch (ArgumentException ex)
            {
                refusal = new SigningRefusedException(SigningRefusalReason.ContextRequired, ex.Message);
            }
        }
        if (refusal != null)
        {
            await RecordAsync("ExportKey", context, key, null, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        await RecordAsync("ExportKey", context, key, null, allowed: true, reason: null, SHA256.HashData(bytes!), cancellationToken);
        return bytes!;
    }

    /// <summary>
    /// The restore import: a whole keystore file from a backup replaces the one in place once
    /// its signature verifies against the pinned signer, which the persistence checks before it
    /// moves anything. Allowed under Restore or Bootstrap only, to a named caller, locked or
    /// not: restoring the keystore is how a signer comes to hold keys. A file that does not
    /// verify is refused as <see cref="SigningRefusalReason.IntegrityFailure"/>, audited as such,
    /// and nothing in place has changed. The keys in the restored file are served after the
    /// node restarts and unlocks it; nothing is loaded here.
    /// </summary>
    private async Task<KeyRef> ImportKeystoreFileAsync(KeyMaterial material, SigningContext context, CancellationToken cancellationToken)
    {
        var key = KeyRef.ForKeystore(material.Keystore);
        var refusal = JudgeKeystoreFile(context, key, material.Format, KeyMaterial.KeystoreFile, SigningPurpose.Restore, SigningPurpose.Bootstrap);
        if (refusal == null && material.CertificateId != Guid.Empty)
            refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "A keystore file is imported whole; it names a keystore, not a certificate.");
        var dataHash = SHA256.HashData(material.Wrapped);
        if (refusal == null)
        {
            try
            {
                _persistence.ImportKeystoreFile(material.Keystore, material.Wrapped);
            }
            catch (Exception ex) when (ex is System.Security.SecurityException or CryptographicException or InvalidDataException)
            {
                refusal = new SigningRefusedException(SigningRefusalReason.IntegrityFailure,
                    $"The keystore file '{material.Keystore}' offered for restore did not verify against the pinned signer: {ex.Message}");
            }
            catch (ArgumentException ex)
            {
                refusal = new SigningRefusedException(SigningRefusalReason.ContextRequired, ex.Message);
            }
        }
        if (refusal != null)
        {
            await RecordAsync("ImportKey", context, key, null, allowed: false, refusal.Message, dataHash, cancellationToken);
            throw refusal;
        }

        _owners.Clear();
        await RecordAsync("ImportKey", context, key, null, allowed: true, reason: null, dataHash, cancellationToken);
        _logger.LogInformation("Signer: keystore file {Keystore} restored; its keys serve after the next unlock.", material.Keystore);
        return key;
    }

    /// <summary>
    /// The other half of a restore: the state restored has no SSH keystore
    /// (<see cref="KeyMaterial.KeystoreFileAbsent"/>), so a file the signer still keeps under
    /// that name is moved aside as <c>name.bak.&lt;timestamp&gt;</c>. Allowed under Restore only,
    /// to a named caller, for <see cref="KeyRef.SshKeystore"/> only, with no bytes, and only
    /// while the database has no <c>Keystores</c> row for it: such a file cannot be unlocked,
    /// and would leave the signer locked at its next start. A keystore the database knows is
    /// never moved aside this way. With no file there is nothing to do, and that is allowed
    /// too. Locked or not, as the restore of a file is.
    /// </summary>
    private async Task<KeyRef> MoveAbsentKeystoreAsideAsync(KeyMaterial material, SigningContext context, CancellationToken cancellationToken)
    {
        var key = KeyRef.ForKeystore(material.Keystore);
        var refusal = JudgeKeystoreFile(context, key, material.Format, KeyMaterial.KeystoreFileAbsent, SigningPurpose.Restore);
        if (refusal == null && material.CertificateId != Guid.Empty)
            refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "A keystore is declared absent whole; the declaration names a keystore, not a certificate.");
        if (refusal == null && !string.Equals(material.Keystore, KeyRef.SshKeystore, StringComparison.Ordinal))
            refusal = new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Only {KeyRef.SshKeystore} can be declared absent by a restore; '{material.Keystore}' is never moved aside this way.");
        if (refusal == null && material.Wrapped.Length != 0)
            refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "A keystore declared absent carries no bytes.");
        if (refusal == null)
        {
            using var scope = _scopes.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            if (await db.Keystores.AsNoTracking().AnyAsync(k => k.Name == KeyRef.SshKeystore, cancellationToken))
                refusal = new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                    $"The database has a Keystores row for {KeyRef.SshKeystore}; a keystore the database knows is not moved aside. Restore its file instead.");
        }

        string? movedTo = null;
        if (refusal == null)
        {
            try
            {
                movedTo = _persistence.MoveKeystoreFileAside(material.Keystore);
            }
            catch (ArgumentException ex)
            {
                refusal = new SigningRefusedException(SigningRefusalReason.ContextRequired, ex.Message);
            }
        }
        if (refusal != null)
        {
            await RecordAsync("ImportKey", context, key, null, allowed: false, refusal.Message, null, cancellationToken);
            throw refusal;
        }

        await RecordAsync("ImportKey", context, key, null, allowed: true,
            movedTo == null ? "Declared absent by a restore; the signer kept no such file." : $"Declared absent by a restore; the file was moved aside as {movedTo}.",
            null, cancellationToken);
        if (movedTo != null)
            _logger.LogWarning("Signer: {Keystore} is not part of the restored state and has no Keystores row; it was moved aside as {MovedTo}. "
                + "Its keys are served until this signer restarts.", material.Keystore, movedTo);
        return key;
    }

    /// <summary>
    /// What the two keystore-file operations share: the context names a caller, the purpose is
    /// one of those the operation allows, the reference names a whole keystore and the format is
    /// the keystore-file one. The lock state is not consulted: neither operation needs a key.
    /// </summary>
    private static SigningRefusedException? JudgeKeystoreFile(SigningContext context, KeyRef key, string format, string expectedFormat, params SigningPurpose[] allowed)
    {
        if (string.IsNullOrWhiteSpace(context.Caller))
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "A keystore file moves only for a named caller; a context with no caller moves nothing.");
        if (!allowed.Contains(context.Purpose))
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A keystore file moves whole only under {string.Join(" or ", allowed)}, not {context.Purpose}.");
        if (!key.IsKeystoreFile)
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The keystore-file wrap applies to a whole keystore, not to the key {key}.");
        if (!string.Equals(format, expectedFormat, StringComparison.OrdinalIgnoreCase))
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"A whole keystore moves only in the '{expectedFormat}' format, not '{format}'.");
        return null;
    }

    /// <summary>
    /// What every PKCS#12 export shares before the key is even looked at: the signer is
    /// unlocked, the context names a caller, the purpose is <see cref="SigningPurpose.Export"/>
    /// and nothing else, and the wrap is one the signer produces. A backup never takes a key out
    /// one at a time under a password the caller picks; it takes whole keystore files, which
    /// branch off before this check.
    /// </summary>
    private SigningRefusedException? JudgeExportContext(SigningContext context, ExportWrap wrap)
    {
        if (!_unlocked)
            return new SigningRefusedException(SigningRefusalReason.SignerLocked, "The signer has not unlocked its keystore.");
        if (string.IsNullOrWhiteSpace(context.Caller))
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "An export names the caller it is for; a context with no caller exports nothing.");
        if (context.Purpose != SigningPurpose.Export)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                context.Purpose == SigningPurpose.Backup
                    ? "A backup takes whole keystore files, never a single key as PKCS#12."
                    : $"Keys leave the signer as PKCS#12 only under an Export context, not {context.Purpose}.");
        if (!string.Equals(wrap.Format, ExportWrap.Pkcs12, StringComparison.OrdinalIgnoreCase))
            return new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The signer does not wrap an exported key as '{wrap.Format}'; it produces '{ExportWrap.Pkcs12}'.");
        return null;
    }

    /// <summary>
    /// The export policy table over the kind of key: only an end-entity key leaves, to its
    /// holder; a CA, responder, TSA, CMP or system key is never handed out as PKCS#12, under
    /// any purpose.
    /// </summary>
    private static SigningRefusedException? JudgeExport(CachedOwner owner, SigningContext context, KeyRef key)
    {
        if (context.Purpose != SigningPurpose.Export || owner.Kind != KeyKind.EndEntity)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A {owner.Kind} key is not exported to a holder; only an end-entity key leaves under Export.");
        return null;
    }

    /// <summary>
    /// The key of an end-entity certificate is not in the keystore: before re-download ended the
    /// node wrapped it under a CA's public key and stored the wrap on the certificate row. This
    /// reads that wrap, finds the CA that made it by the serial the row records (or, for rows
    /// older than that column, the system signing CA), and opens it the one way the row says it
    /// is wrapped (<see cref="OpenStoredKey"/>): the passphrase-derived wrap, or, for a row the
    /// start-time re-wrap has not reached, the wrap its CA key's type gave it. A row with no
    /// wrap is the normal case for every certificate issued since, and is refused with the
    /// reason that tells the holder where their key went.
    /// </summary>
    private async Task<(AsymmetricKeyParameter? Key, SigningRefusedException? Refusal)> UnwrapStoredEndEntityKeyAsync(
        CachedOwner owner, KeyRef key, CancellationToken cancellationToken)
    {
        CertificateEntity? row;
        using (var scope = _scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            row = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == key.CertificateId, cancellationToken);
        }
        if (row == null || row.EncryptedPrivateKey == null || row.AesKeyEncryptionIv == null || row.EncryptedAesForPrivateKey == null)
            return (null, new SigningRefusedException(SigningRefusalReason.UnknownKey,
                $"The signer holds no key for {key}: a key the CA generates is delivered once, in the download that carries the request, and is not kept."));

        var wrap = StoredWrap.Of(row);
        var (wrapper, software, refusal) = ResolveStoredKeyWrapper(wrap, key.ToString());
        if (refusal != null)
            return (null, refusal);

        try
        {
            return (OpenStoredKey(wrap, wrapper!, software!), null);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Signer: the stored key of {Key} could not be unwrapped.", key);
            return (null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The stored key of {key} could not be unwrapped with the CA key that wrapped it."));
        }
    }

    /// <summary>
    /// A key the signer holds itself in its keystore: it must be a software key, since a PKCS#11
    /// key never leaves its token. The export policy lets only an end-entity key reach here.
    /// </summary>
    private (AsymmetricKeyParameter? Key, SigningRefusedException? Refusal) HeldSoftwareKey(CachedOwner owner, KeyRef key)
    {
        var handle = _keystore.GetPrivateKeyFor(owner.Certificate);
        if (handle == null)
            return (null, new SigningRefusedException(SigningRefusalReason.UnknownKey, $"The signer holds no private key for {key}."));
        if (handle is not SoftwarePrivateKeyHandle software)
            return (null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The key {key} is held on a PKCS#11 token and never leaves it."));
        return (software.PrivateKey, null);
    }

    /// <summary>
    /// Places the key and its certificate, followed by the chain the wrap carries, in a
    /// PKCS#12 under the wrap's password. The alias is the one the export service has always
    /// written, so the file opens in the same tools as before. A post-quantum key is written
    /// in the modern form <see cref="Pkcs12Codec"/> describes.
    /// </summary>
    private static byte[] WrapAsPkcs12(AsymmetricKeyParameter privateKey, X509Certificate certificate, ExportWrap wrap)
    {
        var entries = new List<X509Certificate> { certificate };
        foreach (var der in wrap.Chain ?? Array.Empty<byte[]>())
            entries.Add(new X509Certificate(der));

        return Pkcs12Codec.Write("certificate", privateKey, entries, wrap.Password);
    }

    /// <summary>
    /// Holds a pending key to the scope and CA the generating context named, when it named
    /// them and the operating context names them too. A space and the instance never match.
    /// </summary>
    private static SigningRefusedException? HoldPendingToContext(PendingKey pending, SigningContext context, KeyRef key)
    {
        if ((pending.SpaceId != null && context.SpaceId != null && pending.SpaceId != context.SpaceId)
            || (pending.InstanceScope && context.SpaceId != null)
            || (pending.SpaceId != null && context.InstanceScope))
            return new SigningRefusedException(SigningRefusalReason.TenantMismatch,
                $"The generated key {key} was generated for {(pending.InstanceScope ? "the instance" : $"space {pending.SpaceId}")}, not {(context.InstanceScope ? "the instance" : $"space {context.SpaceId}")}.");
        if (pending.CaId != null && context.CaId != null && pending.CaId != context.CaId)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"The generated key {key} was generated for CA {pending.CaId}, not CA {context.CaId}.");
        return null;
    }

    /// <summary>
    /// Holds a CA-owned key to its CA: the context must name the owning CA, and a scope it
    /// states must be the owning CA's: its space, or the instance for an instance CA.
    /// </summary>
    private static SigningRefusedException? HoldToOwner(CachedOwner owner, SigningContext context, KeyRef key)
    {
        if (context.CaId == null)
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                $"Signing with the {owner.Kind} key {key} requires the context to name the CA the operation is for.");
        if (context.CaId != owner.CaId)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"The {owner.Kind} key {key} belongs to CA {owner.CaId}, not CA {context.CaId}.");
        if ((context.SpaceId != null && context.SpaceId != owner.SpaceId) || (context.InstanceScope && owner.SpaceId != null))
            return new SigningRefusedException(SigningRefusalReason.TenantMismatch,
                $"The {owner.Kind} key {key} belongs to {DescribeScope(owner.SpaceId)}, not {(context.InstanceScope ? "the instance" : $"space {context.SpaceId}")}.");
        return null;
    }

    /// <summary>
    /// Holds a commit to the CA that owns <paramref name="certificateId"/>, soft-deleted or not.
    /// The new key of a re-key binds only to the head of its CA's pending key generation
    /// (<see cref="JudgeRekeyCommitOwnerAsync"/>). Any other key generated for a CA binds only to a certificate of that CA
    /// (<see cref="SigningRefusalReason.CaMismatch"/>). Under an infrastructure context the
    /// certificate must be the OCSP responder, TSA or CMP signer certificate of a CA
    /// (<see cref="SigningRefusalReason.PurposeNotPermitted"/> otherwise), and that CA is held to
    /// the context as <see cref="HoldToOwner"/> holds a signing key: the context names it, and a
    /// scope it states is that CA's.
    /// </summary>
    private async Task<SigningRefusedException?> JudgeCommitOwnerAsync(PendingKey pending, Guid certificateId, SigningContext context, KeyRef key, CancellationToken cancellationToken)
    {
        var infrastructure = context.Purpose == SigningPurpose.Infrastructure;
        if (pending.CaId == null && !infrastructure)
            return null;

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        if (pending.RekeyOfCaId is Guid rekeyed)
            return await JudgeRekeyCommitOwnerAsync(db, pending, rekeyed, certificateId, key, cancellationToken);
        var owner = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .Where(c => c.CertificateId == certificateId || c.OcspResponderCertificateId == certificateId
                     || c.TsaCertificateId == certificateId || c.CmpSigningCertificateId == certificateId)
            .Select(c => new { c.Id, c.SpaceId, IsCaCertificate = c.CertificateId == certificateId })
            .FirstOrDefaultAsync(cancellationToken);

        if (pending.CaId is Guid pendingCa && owner?.Id != pendingCa)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"The generated key {key} was generated for CA {pendingCa}; certificate {certificateId} belongs to {(owner == null ? "no CA" : $"CA {owner.Id}")}.");
        if (!infrastructure)
            return null;
        if (owner == null || owner.IsCaCertificate)
            return new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Certificate {certificateId} is no CA's OCSP responder, TSA or CMP signer certificate; an infrastructure key binds only to one.");
        if (context.CaId == null)
            return new SigningRefusedException(SigningRefusalReason.ContextRequired,
                $"Committing an infrastructure key requires the context to name the CA certificate {certificateId} belongs to.");
        if (context.CaId != owner.Id)
            return new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"Certificate {certificateId} belongs to CA {owner.Id}, not CA {context.CaId}.");
        if ((context.SpaceId != null && context.SpaceId != owner.SpaceId) || (context.InstanceScope && owner.SpaceId != null))
            return new SigningRefusedException(SigningRefusalReason.TenantMismatch,
                $"Certificate {certificateId} belongs to CA {owner.Id} of {DescribeScope(owner.SpaceId)}, not {(context.InstanceScope ? "the instance" : $"space {context.SpaceId}")}.");
        return null;
    }

    /// <summary>
    /// Reads the certificate row a key is being bound to and checks that it carries the key's
    /// public half. A row that is missing, unparseable or for another key is a
    /// <see cref="SigningRefusalReason.CertificateMismatch"/>.
    /// </summary>
    private async Task<(X509Certificate? Certificate, SigningRefusedException? Refusal)> MatchCertificateAsync(
        KeyRef key, Guid certificateId, byte[] publicKeyDer, CancellationToken cancellationToken)
    {
        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var row = await db.Certificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == certificateId, cancellationToken);
        var cert = row == null ? null : TryParse(row);
        if (cert == null)
            return (null, new SigningRefusedException(SigningRefusalReason.CertificateMismatch,
                $"No certificate row {certificateId} exists to bind the key {key} to."));

        var certPublicKeyDer = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(cert)).GetDerEncoded();
        if (!certPublicKeyDer.AsSpan().SequenceEqual(publicKeyDer))
            return (null, new SigningRefusedException(SigningRefusalReason.CertificateMismatch,
                $"Certificate {certificateId} does not carry the public key of {key}; the key is not bound to it."));
        return (cert, null);
    }

    /// <summary>
    /// Writes a key and its certificate through the persistence, then registers the identity so
    /// the key resolves at once, and forgets any classification of the certificate made before
    /// the key existed. A Composite ML-DSA key is written as one PKCS#8 entry holding both halves.
    /// </summary>
    private void Persist(SoftwarePrivateKeyHandle handle, X509Certificate certificate, KeyRef key)
    {
        var privateKeyDer = KeyCodec.PrivateKeyInfoOf(handle.PrivateKey).GetDerEncoded();
        try
        {
            _persistence.Append(privateKeyDer, certificate.GetEncoded());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateKeyDer);
        }
        _keystore.RegisterSigner(certificate, handle);
        _owners.TryRemove(key.CertificateId, out _);
        _logger.LogInformation("Signer: key committed for certificate {CertificateId} ({Subject}).", key.CertificateId, certificate.SubjectDN);
    }

    /// <summary>
    /// Works out what kind of key a certificate's is and which CA owns it, from the database, and
    /// the key generation it belongs to with that generation's state
    /// (<see cref="ReadKeyGenerationAsync"/>). The kind is decided as before generations existed:
    /// by the CA row that names the certificate, so a key of a generation that is not active is
    /// classified as any certificate no CA row names, and signs nothing.
    /// Cached for <see cref="ClassificationTtl"/>; a certificate that is not known is not cached,
    /// since the row it lacks may be written a moment later, and neither is a key whose state the
    /// signer recorded ahead of the database, which is about to follow.
    /// </summary>
    private async Task<CachedOwner?> ClassifyAsync(Guid certificateId, CancellationToken cancellationToken)
    {
        if (_owners.TryGetValue(certificateId, out var cached) && cached.ExpiresAt > DateTime.UtcNow)
            return cached;

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();

        var row = await db.Certificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == certificateId, cancellationToken);
        if (row == null)
            return null;
        var cert = TryParse(row);
        if (cert == null)
        {
            _logger.LogWarning("Signer: certificate {CertificateId} could not be parsed from its row; refusing to sign with it.", certificateId);
            return null;
        }

        var ca = await db.CertificateAuthorities.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == certificateId
                                   || c.OcspResponderCertificateId == certificateId
                                   || c.TsaCertificateId == certificateId
                                   || c.CmpSigningCertificateId == certificateId, cancellationToken);

        KeyOwner owner;
        if (ca == null)
            owner = new KeyOwner(row.IsCA ? KeyKind.Unknown : KeyKind.EndEntity, null, null);
        else if (ca.CertificateId == certificateId)
            owner = new KeyOwner(KeyKind.Ca, ca.Id, ca.SpaceId);
        else if (ca.OcspResponderCertificateId == certificateId)
            owner = new KeyOwner(KeyKind.OcspResponder, ca.Id, ca.SpaceId);
        else if (ca.TsaCertificateId == certificateId)
            owner = new KeyOwner(KeyKind.Tsa, ca.Id, ca.SpaceId);
        else
            owner = new KeyOwner(KeyKind.CmpSigner, ca.Id, ca.SpaceId);

        var (generation, generationKeyId) = await ReadKeyGenerationAsync(db, certificateId, ca, cancellationToken);
        // A certificate no CA row names may be the head or a helper of a key the CA no longer
        // issues with (or does not issue with yet): it has that role's kind, and its state decides.
        if (ca == null && generation != null)
            owner = await NonActiveOwnerAsync(db, generation, certificateId, owner, cancellationToken);
        var (applied, settled) = await AppliedStateAsync(owner, cert, generation, generationKeyId, ca);
        var entry = new CachedOwner(owner.Kind, owner.CaId, owner.SpaceId, cert, DateTime.UtcNow + ClassificationTtl, generation, applied);
        if (settled)
            _owners[certificateId] = entry;
        return entry;
    }

    private static X509Certificate? TryParse(CertificateEntity row)
    {
        try
        {
            if (row.RawCertificate is { Length: > 0 })
                return new X509Certificate(row.RawCertificate);
            if (!string.IsNullOrWhiteSpace(row.Pem))
                return CertificateUtil.ParseFromPem(row.Pem);
        }
        catch
        {
            // Reported by the caller; an unparseable row is treated as not known.
        }
        return null;
    }

    /// <summary>
    /// Writes the decision. The signer's record is the point of the signer, so a sink that
    /// fails is an error. In process it does not withhold a signature the policy allowed: the
    /// node's own audit still sees the issuance, and a database that cannot take one insert has
    /// already stopped the caller before it got here. The signer role runs fail-closed instead:
    /// its record is the only one, so a decision it cannot write is refused as
    /// <see cref="SigningRefusalReason.AuditUnavailable"/> before any result leaves it, and the
    /// signature, key or file the operation produced is dropped with it. <paramref name="summary"/>
    /// is what an SSH certificate decision was asked to certify, and null for every other operation.
    /// </summary>
    private async Task RecordAsync(string operation, SigningContext context, KeyRef? key, SignatureAlgorithm? algorithm,
        bool allowed, string? reason, byte[]? dataHash, CancellationToken cancellationToken,
        SecretKind? secretKind = null, string? wrappingKeyId = null, string? summary = null)
    {
        var decision = new SignerDecision(DateTime.UtcNow, operation, context, key, algorithm, allowed, reason, dataHash, secretKind, wrappingKeyId, summary);
        try
        {
            await _audit.RecordAsync(decision, cancellationToken);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Signer: audit record could not be written for {Operation} on {Key} by {Caller} ({Purpose}, allowed={Allowed}).",
                operation, key, context.Caller, context.Purpose, allowed);
            if (_failClosedOnAuditFailure)
                throw new SigningRefusedException(SigningRefusalReason.AuditUnavailable,
                    $"The signer could not record its decision on {operation} and does not act unrecorded: {ex.Message}");
        }
    }

    private readonly record struct KeyOwner(KeyKind Kind, Guid? CaId, Guid? SpaceId);

    /// <summary>
    /// A classified key: its kind, owning CA and space, certificate, when the classification
    /// expires, its key generation when one is recorded, and the state the signer applies to its
    /// key (<see cref="AppliedStateAsync"/>): null for a key that is not a CA's or its helper's,
    /// <c>Active</c> for the key a CA issues with, and the restricting state of any other.
    /// </summary>
    private sealed record CachedOwner(KeyKind Kind, Guid? CaId, Guid? SpaceId, X509Certificate Certificate, DateTime ExpiresAt,
        SignerKeyGeneration? Generation = null, string? AppliedState = null);

    /// <summary>
    /// A key generated but not yet committed: the reference the signer minted for it, the handle
    /// it signs with, its public half, and the context that generated it, which is the only
    /// context it signs under.
    /// </summary>
    /// <param name="Ref">The reference the signer minted for the key.</param>
    /// <param name="Handle">The key.</param>
    /// <param name="PublicKeyDer">Its public half, DER SubjectPublicKeyInfo.</param>
    /// <param name="Purpose">The purpose of the context that generated it.</param>
    /// <param name="SpaceId">The space that context stated.</param>
    /// <param name="CaId">The CA that context named.</param>
    /// <param name="InstanceScope">Whether that context stated the instance.</param>
    /// <param name="CeremonyId">The ceremony that context named.</param>
    /// <param name="RekeyOfCaId">For the new key of a re-key (<see cref="KeySpec.RekeyUsage"/>), the CA being re-keyed; null for any other key.</param>
    private sealed record PendingKey(KeyRef Ref, SoftwarePrivateKeyHandle Handle, byte[] PublicKeyDer, SigningPurpose Purpose, Guid? SpaceId, Guid? CaId, bool InstanceScope, Guid? CeremonyId,
        Guid? RekeyOfCaId = null)
    {
        private readonly object _gate = new();

        /// <summary>
        /// Whether this key may be certified as a CA: it was generated under a ceremony context
        /// naming no existing CA, which is how CA creation generates a CA's key, or it is the new
        /// key of a re-key of the CA the context named; the ceremony check held either to the
        /// scope's ceremony or waiver. Delegated keys, generated under an infrastructure context or
        /// a ceremony context naming their CA without the re-key usage, never may. A re-key key is
        /// certified only under <see cref="SigningPurpose.CaRekey"/>.
        /// </summary>
        public bool MayBecomeCa => Purpose == SigningPurpose.Ceremony && (CaId == null || RekeyOfCaId != null);

        /// <summary>The subject this key was certified under as a CA, by its own self-signature or a parent's; null until then.</summary>
        public X509Name? CertifiedSubject { get; private set; }

        /// <summary>
        /// The certificate of the parent CA that certified this key as a CA, whose path PQC Only
        /// judges when this key signs a certificate; null until then and for a self-signed root.
        /// </summary>
        public Guid? CertifiedBy { get; private set; }

        /// <summary>
        /// Records that this key is certified as a CA under <paramref name="subject"/>, by the parent
        /// CA certificate <paramref name="certifiedBy"/> or by itself (null). A key is certified as a
        /// CA once: false when it already was.
        /// </summary>
        public bool TryCertify(X509Name subject, Guid? certifiedBy = null)
        {
            lock (_gate)
            {
                if (CertifiedSubject != null)
                    return false;
                CertifiedSubject = subject;
                CertifiedBy = certifiedBy;
                return true;
            }
        }

        /// <summary>Holds a fresh key pair pending under a new reference; <paramref name="rekeyOfCaId"/> marks the new key of a re-key of that CA.</summary>
        public static PendingKey From(AsymmetricCipherKeyPair keyPair, SigningContext context, Guid? rekeyOfCaId = null) => new(
            new KeyRef(Guid.NewGuid()),
            new SoftwarePrivateKeyHandle(keyPair.Private),
            KeyCodec.SubjectPublicKeyInfoOf(keyPair.Public).GetDerEncoded(),
            context.Purpose, context.SpaceId, context.CaId, context.InstanceScope, context.CeremonyId, rekeyOfCaId);
    }
}
