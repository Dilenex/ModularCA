using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Signing;

namespace ModularCA.Core.Services;

/// <summary>A sealed secret a pass left as it was, and why.</summary>
/// <param name="Where">The place the secret is kept: <c>setting:KEY</c>, <c>cmp-token:ID</c> or <c>acme-eab-key:ID</c>.</param>
/// <param name="Reason">The signer's refusal reason, or one of the pass's own (<see cref="SealedSecretResealReport"/>).</param>
/// <param name="Detail">A sentence. It names kinds, places and key ids, never anything of a secret or an envelope.</param>
public sealed record SealedSecretLeft(string Where, string Reason, string Detail);

/// <summary>What one pass of <see cref="SealedSecretReseal"/> did and what it left.</summary>
/// <param name="Resealed">Secrets now sealed under the current derivation that were not before the pass.</param>
/// <param name="Left">How many secrets were left as they were, by the signer's refusal reason or one of the pass's own.</param>
/// <param name="Examples">The first few of the secrets left, with a sentence for each.</param>
/// <param name="AwaitingSettings">Secret settings still in a legacy envelope after the pass.</param>
/// <param name="AwaitingCmpSecrets">CMP shared secrets still in a legacy envelope after the pass.</param>
/// <param name="WaitingOnSigner">The pass stopped, or did not begin, because the signer is locked or out of reach; it is run again.</param>
/// <param name="SignerState">Why the pass waits on the signer, as a sentence; null otherwise.</param>
/// <param name="HeldByAnotherNode">Another process of this instance is running the pass; this one touched nothing.</param>
/// <param name="StoppedEarly">The signer answered "unsupported" for every secret of a whole batch, so the rest were not offered to it.</param>
/// <param name="AwaitingEabKeys">
/// Unused ACME external account binding keys still in the clear, as a build before 0.4.7 stored
/// them, or in a legacy envelope, after the pass.
/// </param>
/// <param name="ErasedEabKeys">Used ACME external account binding keys whose material the pass erased.</param>
public sealed record SealedSecretResealReport(
    int Resealed,
    IReadOnlyDictionary<string, int> Left,
    IReadOnlyList<SealedSecretLeft> Examples,
    int AwaitingSettings,
    int AwaitingCmpSecrets,
    bool WaitingOnSigner = false,
    string? SignerState = null,
    bool HeldByAnotherNode = false,
    bool StoppedEarly = false,
    int AwaitingEabKeys = 0,
    int ErasedEabKeys = 0)
{
    /// <summary>The <see cref="Left"/> entry for a secret whose call failed without the signer refusing it.</summary>
    public const string Failed = "Failed";

    /// <summary>The <see cref="Left"/> entry for a row that changed between the read and the write; the next pass looks again.</summary>
    public const string Changed = "Changed";

    /// <summary>The <see cref="Left"/> entry for a row whose new envelope did not read back as written; the write was undone.</summary>
    public const string NotWritten = "NotWritten";

    /// <summary>The <see cref="Left"/> entry for a stored value that is not the text of an envelope.</summary>
    public const string Unreadable = "Unreadable";

    /// <summary>A pass that found nothing to do.</summary>
    public static SealedSecretResealReport Nothing { get; } = new(0, new Dictionary<string, int>(), [], 0, 0);

    /// <summary>Secrets the pass looked at.</summary>
    public int Examined => Resealed + Left.Values.Sum();

    /// <summary>Secrets still in a legacy envelope, or EAB keys still in the clear, after the pass.</summary>
    public int Awaiting => AwaitingSettings + AwaitingCmpSecrets + AwaitingEabKeys;

    /// <summary>Whether the pass has to be run again without waiting for the next start.</summary>
    public bool RunAgain => WaitingOnSigner || HeldByAnotherNode;
}

/// <summary>
/// The start-time re-seal of the secrets the node keeps in its database behind the signer: the
/// secret settings (<c>SettingsSecrets.Value</c>), the CMP shared secrets
/// (<c>EnrollmentTokens.CmpSecretWrapped</c>) and the ACME external account binding keys
/// (<c>AcmeEabKeys.HmacKeyWrapped</c>). A build up to 0.4.6 sealed the first two under a key
/// derived from the system key alone (envelope versions 1 and 2), which whoever can compute
/// that key from its certificate can derive. This finds every such envelope and asks the signer
/// for the same secret under the current seal (<see cref="ISigningService.ResealSecretAsync"/>),
/// which also needs the keystore's secondary passphrase. It runs in the control role and sees
/// no secret of those: an envelope goes to the signer and an envelope comes back.
/// </summary>
/// <remarks>
/// <para>
/// It runs at every start, after the node has read its secrets, because a restore of an older
/// backup brings legacy envelopes back. Each secret is its own unit: the signer checks the new
/// envelope opens to the same secret before it returns it, and the pass replaces the old
/// envelope with one statement that changes the row only while it still holds the envelope that
/// was read, then reads the row back before it commits. A pass that stops anywhere is resumed
/// by the next, and a second pass finds nothing. A secret setting keeps its version and its
/// revision: its value did not change.
/// </para>
/// <para>
/// A secret the signer refuses (it does not open, the key it names is gone, the signer has no
/// secondary passphrase or predates the call) is left exactly as it is, counted and reported,
/// and stops neither the others nor the start. A locked or unreachable signer stops the pass,
/// which is run again when the signer answers. Two processes do not run the pass at once
/// (<see cref="StartupPassLock"/>).
/// </para>
/// <para>
/// A build before 0.4.7 stored the ACME external account binding keys in the clear
/// (<c>AcmeEabKeys.HmacKey</c>). The pass seals each unused one (<see cref="AcmeEabKeyMaterial"/>),
/// opens the new envelope to check it holds the same key, and then writes the envelope and
/// clears the key in the clear with one statement that changes the row only while it is still
/// unused and still holds what was read, reading the row back before it commits. A row is
/// therefore always either in the clear, which new-account still reads, or sealed, never
/// neither; a pass that stops leaves the rest in the clear for the next. The material of a used
/// key, which nothing reads again, is erased (the migration erases it on upgrade; a restore of
/// an older backup can bring it back).
/// </para>
/// </remarks>
public sealed class SealedSecretReseal
{
    /// <summary>The caller identity the pass asks the signer under.</summary>
    public const string SignerCaller = "sealed-secret-reseal";

    /// <summary>How many CMP shared secrets a batch reads.</summary>
    public const int DefaultBatchSize = 200;

    /// <summary>How many of the secrets left a report carries as examples.</summary>
    public const int MaxExamples = 10;

    /// <summary>The second integer of the advisory lock, in <see cref="StartupPassLock.LockClass"/>.</summary>
    public const int LockKey = 2;

    private const string WrappedSettingKind = "wrapped";

    /// <summary>
    /// How the base64 text of a legacy envelope that holds a CMP shared secret begins: the
    /// magic, the version and the kind are its first six bytes, which are eight characters.
    /// </summary>
    private static readonly string LegacyCmpPrefixV1 = CmpPrefix(WrappedSecretEnvelope.Version1);
    private static readonly string LegacyCmpPrefixV2 = CmpPrefix(WrappedSecretEnvelope.Version2);

    private readonly ModularCADbContext _db;
    private readonly ISigningService _signer;
    private readonly IAuditService _audit;
    private readonly ILogger<SealedSecretReseal> _logger;
    private readonly int _batchSize;

    /// <summary>Creates the pass over the application database, the signer and the audit.</summary>
    /// <param name="db">The application database, in a scope of the pass's own.</param>
    /// <param name="signer">The signer that re-seals.</param>
    /// <param name="audit">Where a pass that looked at any secret is recorded.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="batchSize">How many CMP shared secrets a batch reads.</param>
    public SealedSecretReseal(ModularCADbContext db, ISigningService signer, IAuditService audit, ILogger<SealedSecretReseal> logger, int batchSize = DefaultBatchSize)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(batchSize, 1);
        _db = db;
        _signer = signer;
        _audit = audit;
        _logger = logger;
        _batchSize = batchSize;
    }

    private static string CmpPrefix(byte version) => Prefix(version, SecretKind.CmpSharedSecret);

    private static string Prefix(byte version, SecretKind kind)
        => Convert.ToBase64String([.. WrappedSecretEnvelope.Magic, version, (byte)kind]);

    private static readonly string LegacyEabPrefixV1 = Prefix(WrappedSecretEnvelope.Version1, SecretKind.AcmeEabKey);
    private static readonly string LegacyEabPrefixV2 = Prefix(WrappedSecretEnvelope.Version2, SecretKind.AcmeEabKey);

    /// <summary>The unused EAB keys still in the clear, as a build before 0.4.7 stored them.</summary>
    public static IQueryable<AcmeEabKeyEntity> UnsealedEab(IQueryable<AcmeEabKeyEntity> rows)
        => rows.Where(k => !k.IsUsed && k.HmacKey != null && k.HmacKeyWrapped == null);

    /// <summary>The unused EAB keys in a legacy envelope.</summary>
    public static IQueryable<AcmeEabKeyEntity> AwaitingEab(IQueryable<AcmeEabKeyEntity> rows)
        => rows.Where(k => !k.IsUsed && k.HmacKeyWrapped != null
            && (k.HmacKeyWrapped.StartsWith(LegacyEabPrefixV1) || k.HmacKeyWrapped.StartsWith(LegacyEabPrefixV2)));

    /// <summary>The used EAB keys that still hold material, in the clear or sealed.</summary>
    public static IQueryable<AcmeEabKeyEntity> SpentEabWithMaterial(IQueryable<AcmeEabKeyEntity> rows)
        => rows.Where(k => k.IsUsed && (k.HmacKey != null || k.HmacKeyWrapped != null));

    /// <summary>How many unused EAB keys are still in the clear or in a legacy envelope.</summary>
    public static async Task<int> CountEabAwaitingAsync(ModularCADbContext db, CancellationToken cancellationToken = default)
        => await UnsealedEab(db.AcmeEabKeys.AsNoTracking()).CountAsync(cancellationToken)
            + await AwaitingEab(db.AcmeEabKeys.AsNoTracking()).CountAsync(cancellationToken);

    /// <summary>Whether <paramref name="envelope"/> is a legacy envelope: one sealed under the system key alone.</summary>
    public static bool IsLegacy(ReadOnlySpan<byte> envelope)
        => WrappedSecretEnvelope.VersionOf(envelope) is byte version && WrappedSecretEnvelope.IsLegacy(version);

    /// <summary>The enrollment tokens whose CMP shared secret is in a legacy envelope.</summary>
    public static IQueryable<EnrollmentTokenEntity> AwaitingCmp(IQueryable<EnrollmentTokenEntity> rows)
        => rows.Where(t => t.CmpSecretWrapped != null
            && (t.CmpSecretWrapped.StartsWith(LegacyCmpPrefixV1) || t.CmpSecretWrapped.StartsWith(LegacyCmpPrefixV2)));

    /// <summary>
    /// How many sealed secrets in the database are still in a legacy envelope: the secret
    /// settings and the CMP shared secrets. The health check reports the two.
    /// </summary>
    public static async Task<(int Settings, int CmpSecrets)> CountAwaitingAsync(ModularCADbContext db, CancellationToken cancellationToken = default)
    {
        var settings = (await LegacySettingsAsync(db, cancellationToken)).Count;
        var cmp = await AwaitingCmp(db.EnrollmentTokens.AsNoTracking()).CountAsync(cancellationToken);
        return (settings, cmp);
    }

    /// <summary>The wrapped secret settings whose envelope is a legacy one. There are a handful of secret settings, so all are read.</summary>
    private static async Task<List<(string Key, byte[] Envelope)>> LegacySettingsAsync(ModularCADbContext db, CancellationToken cancellationToken)
    {
        var rows = await db.SettingsSecrets.AsNoTracking()
            .Where(s => s.Kind == WrappedSettingKind && s.Value != null)
            .OrderBy(s => s.Key)
            .Select(s => new { s.Key, s.Value })
            .ToListAsync(cancellationToken);
        return rows.Where(r => IsLegacy(r.Value)).Select(r => (r.Key, r.Value!)).ToList();
    }

    /// <summary>
    /// Runs one pass and returns what it did. Nothing here throws for a secret that cannot be
    /// re-sealed; the report carries it. A pass that looked at a secret is logged and audited.
    /// </summary>
    public async Task<SealedSecretResealReport> RunAsync(CancellationToken cancellationToken = default)
    {
        var settings = await LegacySettingsAsync(_db, cancellationToken);
        if (settings.Count == 0 && !await AwaitingCmp(_db.EnrollmentTokens.AsNoTracking()).AnyAsync(cancellationToken)
            && !await UnsealedEab(_db.AcmeEabKeys.AsNoTracking()).AnyAsync(cancellationToken)
            && !await AwaitingEab(_db.AcmeEabKeys.AsNoTracking()).AnyAsync(cancellationToken)
            && !await SpentEabWithMaterial(_db.AcmeEabKeys.AsNoTracking()).AnyAsync(cancellationToken))
        {
            _logger.LogDebug("Sealed secrets: none awaits a re-seal.");
            return SealedSecretResealReport.Nothing;
        }

        await using var held = await StartupPassLock.TryTakeAsync(_db, LockKey, cancellationToken);
        if (held == null)
        {
            _logger.LogInformation("Sealed secrets: another process of this instance is re-sealing them; this one leaves it to that process.");
            return await ReportAsync(new Tally(), cancellationToken) with { HeldByAnotherNode = true };
        }

        var tally = new Tally { Erased = await EraseSpentEabAsync(cancellationToken) };
        SignerHealth health;
        try
        {
            health = await _signer.HealthAsync(cancellationToken);
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning("Sealed secrets: the signer did not report its state ({Error}).", ex.GetType().Name);
            health = SignerHealth.Unreachable();
        }
        if (!health.Unlocked)
            tally.SignerState = health.Backend == SignerHealth.UnreachableBackend ? "the signer cannot be reached" : "the signer is locked";

        if (tally.SignerState == null)
            await SettingsPassAsync(tally, cancellationToken);
        if (tally.SignerState == null)
            await CmpPassAsync(tally, cancellationToken);
        if (tally.SignerState == null)
            await EabSealPassAsync(tally, cancellationToken);
        if (tally.SignerState == null)
            await EabResealPassAsync(tally, cancellationToken);

        var report = await ReportAsync(tally, cancellationToken);
        Log(report);
        await AuditAsync(report);
        return report;
    }

    /// <summary>What a pass counts as it goes.</summary>
    private sealed class Tally
    {
        public int Resealed;
        public readonly Dictionary<string, int> Left = new(StringComparer.Ordinal);
        public readonly List<SealedSecretLeft> Examples = [];
        public string? SignerState;
        public bool StoppedEarly;
        public int Erased;

        public void Leave(string where, string reason, string detail)
        {
            Left[reason] = Left.GetValueOrDefault(reason) + 1;
            if (Examples.Count < MaxExamples)
                Examples.Add(new SealedSecretLeft(where, reason, detail));
        }
    }

    private enum Step { Done, Unsupported, Left, SignerGone }

    private static SigningContext Context => new(SignerCaller, SigningPurpose.SecretReseal, null, null);

    /// <summary>Offers every secret setting in a legacy envelope to the signer, bound to its setting.</summary>
    private async Task SettingsPassAsync(Tally tally, CancellationToken cancellationToken)
    {
        foreach (var (key, envelope) in await LegacySettingsAsync(_db, cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var binding = SettingsSecretBinding.For(key);
            var step = await ResealAsync(binding, envelope, binding, tally,
                sealedAgain => ReplaceSettingAsync(key, envelope, sealedAgain, cancellationToken), cancellationToken);
            if (step == Step.SignerGone)
                return;
        }
    }

    /// <summary>
    /// Offers every CMP shared secret in a legacy envelope to the signer, a batch at a time in
    /// id order. A secret the signer re-seals leaves the set; one it refuses stays in it and is
    /// passed by the id it was read at, so the pass ends.
    /// </summary>
    private async Task CmpPassAsync(Tally tally, CancellationToken cancellationToken)
    {
        Guid? after = null;
        while (true)
        {
            var rows = AwaitingCmp(_db.EnrollmentTokens.AsNoTracking());
            if (after is Guid last)
                rows = rows.Where(t => t.Id.CompareTo(last) > 0);
            var batch = await rows.OrderBy(t => t.Id).Take(_batchSize).Select(t => new { t.Id, t.CmpSecretWrapped }).ToListAsync(cancellationToken);
            if (batch.Count == 0)
                return;
            after = batch[^1].Id;

            var done = 0;
            var unsupported = 0;
            foreach (var row in batch)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var where = $"cmp-token:{row.Id:D}";
                byte[] envelope;
                try
                {
                    envelope = Convert.FromBase64String(row.CmpSecretWrapped!);
                }
                catch (FormatException)
                {
                    tally.Leave(where, SealedSecretResealReport.Unreadable, "The stored text is not base64.");
                    continue;
                }

                var text = row.CmpSecretWrapped!;
                switch (await ResealAsync(where, envelope, binding: null, tally,
                    sealedAgain => ReplaceCmpAsync(row.Id, text, Convert.ToBase64String(sealedAgain), cancellationToken), cancellationToken))
                {
                    case Step.SignerGone: return;
                    case Step.Done: done++; break;
                    case Step.Unsupported: unsupported++; break;
                }
            }

            if (batch.Count < _batchSize)
                return;
            if (done == 0 && unsupported == batch.Count)
            {
                tally.StoppedEarly = true;
                return;
            }
        }
    }

    /// <summary>
    /// Asks the signer to re-seal one envelope and, when it returns a new one, has
    /// <paramref name="replace"/> put it in the old one's place. Everything that can go wrong
    /// with one secret is counted here and stops nothing else.
    /// </summary>
    private async Task<Step> ResealAsync(string where, byte[] envelope, string? binding, Tally tally,
        Func<byte[], Task<Write>> replace, CancellationToken cancellationToken)
    {
        try
        {
            var resealed = await _signer.ResealSecretAsync(envelope, binding, Context, cancellationToken);
            if (!resealed.Resealed)
                return Step.Done;
            if (!WrappedSecretEnvelope.TryRead(resealed.Wrapped, out var header) || header.Version != WrappedSecretEnvelope.CurrentVersion)
            {
                tally.Leave(where, SealedSecretResealReport.NotWritten, "What the signer returned is not an envelope of the current version; nothing was written.");
                return Step.Left;
            }

            switch (await replace(resealed.Wrapped))
            {
                case Write.Written:
                    tally.Resealed++;
                    return Step.Done;
                case Write.Changed:
                    tally.Leave(where, SealedSecretResealReport.Changed, "The row changed while its secret was being re-sealed; nothing was written.");
                    return Step.Left;
                default:
                    tally.Leave(where, SealedSecretResealReport.NotWritten, "The new envelope did not read back as it was written; the write was undone and the row is as it was.");
                    return Step.Left;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Failed(where, ex, tally);
        }
    }

    /// <summary>
    /// What a call to the signer that threw means for the pass: a locked or unreachable signer
    /// stops it; a refusal leaves the one secret, as does any other failure, which is logged.
    /// </summary>
    private Step Failed(string where, Exception ex, Tally tally)
    {
        switch (ex)
        {
            case SigningRefusedException gone when gone.Reason is SigningRefusalReason.SignerLocked or SigningRefusalReason.SignerUnavailable:
                tally.SignerState = gone.Reason == SigningRefusalReason.SignerLocked ? "the signer is locked" : "the signer cannot be reached";
                return Step.SignerGone;
            case SigningRefusedException refused:
                tally.Leave(where, refused.Reason.ToString(), refused.Message);
                return refused.Reason == SigningRefusalReason.OperationUnsupported ? Step.Unsupported : Step.Left;
            default:
                _logger.LogError("Sealed secrets: the re-seal of {Where} failed with {Error}; it was left as it is.", where, ex.GetType().Name);
                tally.Leave(where, SealedSecretResealReport.Failed, $"The call failed ({ex.GetType().Name}).");
                return Step.Left;
        }
    }

    /// <summary>
    /// Erases the material of every used EAB key that still holds some, and returns how many.
    /// Nothing reads a used key again, so this needs no signer.
    /// </summary>
    private async Task<int> EraseSpentEabAsync(CancellationToken cancellationToken)
    {
        if (_db.Database.IsRelational())
            return await SpentEabWithMaterial(_db.AcmeEabKeys)
                .ExecuteUpdateAsync(s => s.SetProperty(k => k.HmacKey, (string?)null).SetProperty(k => k.HmacKeyWrapped, (string?)null), cancellationToken);

        var rows = await SpentEabWithMaterial(_db.AcmeEabKeys).ToListAsync(cancellationToken);
        foreach (var row in rows)
        {
            row.HmacKey = null;
            row.HmacKeyWrapped = null;
        }
        await _db.SaveChangesAsync(cancellationToken);
        _db.ChangeTracker.Clear();
        return rows.Count;
    }

    /// <summary>
    /// Seals every unused EAB key still in the clear, a batch at a time in id order. A key the
    /// signer seals leaves the set; one it refuses stays in the clear and is passed by the id it
    /// was read at, so the pass ends.
    /// </summary>
    private async Task EabSealPassAsync(Tally tally, CancellationToken cancellationToken)
    {
        Guid? after = null;
        while (true)
        {
            var rows = UnsealedEab(_db.AcmeEabKeys.AsNoTracking());
            if (after is Guid last)
                rows = rows.Where(k => k.Id.CompareTo(last) > 0);
            var batch = await rows.OrderBy(k => k.Id).Take(_batchSize).Select(k => new { k.Id, k.HmacKey, k.CertificateAuthorityId }).ToListAsync(cancellationToken);
            if (batch.Count == 0)
                return;
            after = batch[^1].Id;

            var done = 0;
            var unsupported = 0;
            foreach (var row in batch)
            {
                cancellationToken.ThrowIfCancellationRequested();
                switch (await SealEabAsync(row.Id, row.HmacKey!, row.CertificateAuthorityId, tally, cancellationToken))
                {
                    case Step.SignerGone: return;
                    case Step.Done: done++; break;
                    case Step.Unsupported: unsupported++; break;
                }
            }

            if (batch.Count < _batchSize)
                return;
            if (done == 0 && unsupported == batch.Count)
            {
                tally.StoppedEarly = true;
                return;
            }
        }
    }

    /// <summary>
    /// Seals one EAB key that is in the clear: the signer seals it, the new envelope is opened
    /// and compared with the key, and only then does one statement put the envelope in and the
    /// key in the clear out. The key's bytes are zeroed whatever happens.
    /// </summary>
    private async Task<Step> SealEabAsync(Guid id, string plain, Guid? caId, Tally tally, CancellationToken cancellationToken)
    {
        var where = $"acme-eab-key:{id:D}";
        byte[] key;
        try
        {
            key = AcmeEabKeyMaterial.Base64UrlDecode(plain);
        }
        catch (FormatException)
        {
            tally.Leave(where, SealedSecretResealReport.Unreadable, "The stored key is not base64url.");
            return Step.Left;
        }
        if (key.Length < AcmeEabKeyMaterial.MinimumKeyLength)
        {
            CryptographicOperations.ZeroMemory(key);
            tally.Leave(where, SealedSecretResealReport.Unreadable,
                $"The stored key is shorter than {AcmeEabKeyMaterial.MinimumKeyLength} bytes; it is not sealed, and new-account refuses it.");
            return Step.Left;
        }

        byte[]? check = null;
        try
        {
            var sealedText = await AcmeEabKeyMaterial.SealAsync(_signer, key, id, caId, null, cancellationToken);
            check = await _signer.UnwrapBoundSecretAsync(Convert.FromBase64String(sealedText), AcmeEabKeyMaterial.Binding(id),
                AcmeEabKeyMaterial.Context(caId, null), cancellationToken);
            if (!CryptographicOperations.FixedTimeEquals(key, check))
            {
                tally.Leave(where, SealedSecretResealReport.NotWritten, "The new envelope did not open to the same key; nothing was written and the key stays as it was.");
                return Step.Left;
            }

            switch (await ReplaceEabAsync(id, plain, null, sealedText, cancellationToken))
            {
                case Write.Written:
                    tally.Resealed++;
                    return Step.Done;
                case Write.Changed:
                    tally.Leave(where, SealedSecretResealReport.Changed, "The key was used or changed while it was being sealed; nothing was written.");
                    return Step.Left;
                default:
                    tally.Leave(where, SealedSecretResealReport.NotWritten, "The new envelope did not read back as it was written; the write was undone and the row is as it was.");
                    return Step.Left;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return Failed(where, ex, tally);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            if (check != null) CryptographicOperations.ZeroMemory(check);
        }
    }

    /// <summary>
    /// Offers every unused EAB key in a legacy envelope to the signer for the current seal, a
    /// batch at a time in id order, as <see cref="CmpPassAsync"/> does for the CMP shared secrets.
    /// </summary>
    private async Task EabResealPassAsync(Tally tally, CancellationToken cancellationToken)
    {
        Guid? after = null;
        while (true)
        {
            var rows = AwaitingEab(_db.AcmeEabKeys.AsNoTracking());
            if (after is Guid last)
                rows = rows.Where(k => k.Id.CompareTo(last) > 0);
            var batch = await rows.OrderBy(k => k.Id).Take(_batchSize).Select(k => new { k.Id, k.HmacKeyWrapped }).ToListAsync(cancellationToken);
            if (batch.Count == 0)
                return;
            after = batch[^1].Id;

            var done = 0;
            var unsupported = 0;
            foreach (var row in batch)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var where = $"acme-eab-key:{row.Id:D}";
                byte[] envelope;
                try
                {
                    envelope = Convert.FromBase64String(row.HmacKeyWrapped!);
                }
                catch (FormatException)
                {
                    tally.Leave(where, SealedSecretResealReport.Unreadable, "The stored text is not base64.");
                    continue;
                }

                var text = row.HmacKeyWrapped!;
                switch (await ResealAsync(where, envelope, AcmeEabKeyMaterial.Binding(row.Id), tally,
                    sealedAgain => ReplaceEabAsync(row.Id, null, text, Convert.ToBase64String(sealedAgain), cancellationToken), cancellationToken))
                {
                    case Step.SignerGone: return;
                    case Step.Done: done++; break;
                    case Step.Unsupported: unsupported++; break;
                }
            }

            if (batch.Count < _batchSize)
                return;
            if (done == 0 && unsupported == batch.Count)
            {
                tally.StoppedEarly = true;
                return;
            }
        }
    }

    private enum Write { Written, Changed, DidNotVerify }

    /// <summary>
    /// Puts <paramref name="sealedAgain"/> in the place of <paramref name="old"/> on the secret
    /// setting <paramref name="key"/>, only while the row still holds <paramref name="old"/>,
    /// and reads the row back before the transaction commits. The setting's version, revision
    /// and history are not touched: its value did not change. The in-memory provider, which has
    /// neither a conditional UPDATE nor a transaction, gets a tracked check-and-set that is put
    /// back when the read-back fails; it serves the unit tests only.
    /// </summary>
    private async Task<Write> ReplaceSettingAsync(string key, byte[] old, byte[] sealedAgain, CancellationToken cancellationToken)
    {
        if (!_db.Database.IsRelational())
        {
            var row = await _db.SettingsSecrets.FirstOrDefaultAsync(s => s.Key == key, cancellationToken);
            if (row?.Value == null || !row.Value.AsSpan().SequenceEqual(old))
            {
                _db.ChangeTracker.Clear();
                return Write.Changed;
            }
            row.Value = sealedAgain;
            await _db.SaveChangesAsync(cancellationToken);
            _db.ChangeTracker.Clear();
            if (await SettingValueAsync(key, cancellationToken) is { } stored && stored.AsSpan().SequenceEqual(sealedAgain))
                return Write.Written;
            row = await _db.SettingsSecrets.FirstAsync(s => s.Key == key, CancellationToken.None);
            row.Value = old;
            await _db.SaveChangesAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            return Write.DidNotVerify;
        }

        await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);
        var changed = await _db.SettingsSecrets
            .Where(s => s.Key == key && s.Kind == WrappedSettingKind && s.Value == old)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.Value, sealedAgain), cancellationToken);
        if (changed != 1)
        {
            await transaction.RollbackAsync(cancellationToken);
            return Write.Changed;
        }
        if (await SettingValueAsync(key, cancellationToken) is not { } now || !now.AsSpan().SequenceEqual(sealedAgain))
        {
            await transaction.RollbackAsync(cancellationToken);
            return Write.DidNotVerify;
        }
        await transaction.CommitAsync(cancellationToken);
        return Write.Written;
    }

    private Task<byte[]?> SettingValueAsync(string key, CancellationToken cancellationToken)
        => _db.SettingsSecrets.AsNoTracking().Where(s => s.Key == key).Select(s => s.Value).FirstOrDefaultAsync(cancellationToken);

    /// <summary>
    /// Puts <paramref name="sealedAgain"/> in the place of <paramref name="old"/> on the
    /// enrollment token <paramref name="id"/>, as <see cref="ReplaceSettingAsync"/> does for a
    /// setting: conditional on the old text, read back before the commit.
    /// </summary>
    private async Task<Write> ReplaceCmpAsync(Guid id, string old, string sealedAgain, CancellationToken cancellationToken)
    {
        if (!_db.Database.IsRelational())
        {
            var row = await _db.EnrollmentTokens.FirstOrDefaultAsync(t => t.Id == id, cancellationToken);
            if (row == null || !string.Equals(row.CmpSecretWrapped, old, StringComparison.Ordinal))
            {
                _db.ChangeTracker.Clear();
                return Write.Changed;
            }
            row.CmpSecretWrapped = sealedAgain;
            await _db.SaveChangesAsync(cancellationToken);
            _db.ChangeTracker.Clear();
            if (string.Equals(await CmpTextAsync(id, cancellationToken), sealedAgain, StringComparison.Ordinal))
                return Write.Written;
            row = await _db.EnrollmentTokens.FirstAsync(t => t.Id == id, CancellationToken.None);
            row.CmpSecretWrapped = old;
            await _db.SaveChangesAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            return Write.DidNotVerify;
        }

        await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);
        var changed = await _db.EnrollmentTokens
            .Where(t => t.Id == id && t.CmpSecretWrapped == old)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.CmpSecretWrapped, sealedAgain), cancellationToken);
        if (changed != 1)
        {
            await transaction.RollbackAsync(cancellationToken);
            return Write.Changed;
        }
        if (!string.Equals(await CmpTextAsync(id, cancellationToken), sealedAgain, StringComparison.Ordinal))
        {
            await transaction.RollbackAsync(cancellationToken);
            return Write.DidNotVerify;
        }
        await transaction.CommitAsync(cancellationToken);
        return Write.Written;
    }

    private Task<string?> CmpTextAsync(Guid id, CancellationToken cancellationToken)
        => _db.EnrollmentTokens.AsNoTracking().Where(t => t.Id == id).Select(t => t.CmpSecretWrapped).FirstOrDefaultAsync(cancellationToken);

    /// <summary>
    /// Puts the envelope <paramref name="sealedText"/> on the EAB key <paramref name="id"/> and
    /// clears its key in the clear, only while the key is unused and still holds
    /// <paramref name="oldPlain"/> in the clear and <paramref name="oldWrapped"/> sealed, and reads
    /// the row back before the transaction commits, as <see cref="ReplaceCmpAsync"/> does.
    /// </summary>
    private async Task<Write> ReplaceEabAsync(Guid id, string? oldPlain, string? oldWrapped, string sealedText, CancellationToken cancellationToken)
    {
        if (!_db.Database.IsRelational())
        {
            var row = await _db.AcmeEabKeys.FirstOrDefaultAsync(k => k.Id == id, cancellationToken);
            if (row == null || row.IsUsed || row.HmacKey != oldPlain || row.HmacKeyWrapped != oldWrapped)
            {
                _db.ChangeTracker.Clear();
                return Write.Changed;
            }
            row.HmacKeyWrapped = sealedText;
            row.HmacKey = null;
            await _db.SaveChangesAsync(cancellationToken);
            _db.ChangeTracker.Clear();
            if (await EabWrittenAsync(id, sealedText, cancellationToken))
                return Write.Written;
            row = await _db.AcmeEabKeys.FirstAsync(k => k.Id == id, CancellationToken.None);
            row.HmacKeyWrapped = oldWrapped;
            row.HmacKey = oldPlain;
            await _db.SaveChangesAsync(CancellationToken.None);
            _db.ChangeTracker.Clear();
            return Write.DidNotVerify;
        }

        await using var transaction = await _db.Database.BeginTransactionAsync(cancellationToken);
        var changed = await _db.AcmeEabKeys
            .Where(k => k.Id == id && !k.IsUsed && k.HmacKey == oldPlain && k.HmacKeyWrapped == oldWrapped)
            .ExecuteUpdateAsync(s => s.SetProperty(k => k.HmacKeyWrapped, sealedText).SetProperty(k => k.HmacKey, (string?)null), cancellationToken);
        if (changed != 1)
        {
            await transaction.RollbackAsync(cancellationToken);
            return Write.Changed;
        }
        if (!await EabWrittenAsync(id, sealedText, cancellationToken))
        {
            await transaction.RollbackAsync(cancellationToken);
            return Write.DidNotVerify;
        }
        await transaction.CommitAsync(cancellationToken);
        return Write.Written;
    }

    /// <summary>Whether EAB key <paramref name="id"/> holds <paramref name="sealedText"/> sealed and nothing in the clear.</summary>
    private async Task<bool> EabWrittenAsync(Guid id, string sealedText, CancellationToken cancellationToken)
    {
        var row = await _db.AcmeEabKeys.AsNoTracking().Where(k => k.Id == id).Select(k => new { k.HmacKey, k.HmacKeyWrapped }).FirstOrDefaultAsync(cancellationToken);
        return row != null && row.HmacKey == null && string.Equals(row.HmacKeyWrapped, sealedText, StringComparison.Ordinal);
    }

    /// <summary>Counts what still awaits the re-seal, from the database.</summary>
    private async Task<SealedSecretResealReport> ReportAsync(Tally tally, CancellationToken cancellationToken)
    {
        var (settings, cmp) = await CountAwaitingAsync(_db, cancellationToken);
        return new SealedSecretResealReport(tally.Resealed, tally.Left, tally.Examples, settings, cmp,
            WaitingOnSigner: tally.SignerState != null, SignerState: tally.SignerState, StoppedEarly: tally.StoppedEarly,
            AwaitingEabKeys: await CountEabAwaitingAsync(_db, cancellationToken), ErasedEabKeys: tally.Erased);
    }

    private void Log(SealedSecretResealReport report)
    {
        if (report.ErasedEabKeys > 0)
            _logger.LogInformation("Sealed secrets: the material of {Erased} used ACME external account binding key(s) was erased.", report.ErasedEabKeys);
        if (report.Examined > 0)
            _logger.LogInformation(
                "Sealed secrets: {Resealed} sealed again under the keystore's secondary passphrase and the system key together, {Left} left as they are.",
                report.Resealed, report.Left.Values.Sum());

        foreach (var (reason, count) in report.Left.OrderBy(l => l.Key, StringComparer.Ordinal))
        {
            var first = report.Examples.FirstOrDefault(e => e.Reason == reason);
            _logger.LogWarning("Sealed secrets: {Count} left as they are because {Why}. The first: {Where}: {Detail}",
                count, Why(reason), first?.Where ?? "(not kept)", first?.Detail ?? string.Empty);
        }

        if (report.StoppedEarly)
            _logger.LogWarning("Sealed secrets: the signer answered \"unsupported\" for every secret of a batch of {Batch}, so the rest were not offered to it in this pass.", _batchSize);
        if (report.WaitingOnSigner)
            _logger.LogWarning("Sealed secrets: {Awaiting} secret(s) await the re-seal and {SignerState}; the pass runs again when it answers.",
                report.Awaiting, report.SignerState);

        var legacy = report.AwaitingSettings + report.AwaitingCmpSecrets;
        if (legacy > 0)
            _logger.LogWarning(
                "Sealed secrets: {Awaiting} secret(s) are still sealed under the system key alone ({Settings} secret setting(s), {CmpSecrets} CMP shared secret(s)). "
                + "Whoever can compute that key from its certificate, which is in the database, can open them.",
                legacy, report.AwaitingSettings, report.AwaitingCmpSecrets);
        if (report.AwaitingEabKeys > 0)
            _logger.LogWarning(
                "Sealed secrets: {EabKeys} unused ACME external account binding key(s) are kept in the clear or sealed under the system key alone; the pass seals them when the signer can.",
                report.AwaitingEabKeys);
        if (report.Awaiting == 0 && report.Examined > 0)
            _logger.LogInformation("Sealed secrets: every secret the database holds sealed is under the current seal.");
    }

    /// <summary>Why a secret was left, for the log, from the signer's refusal reason or the pass's own.</summary>
    public static string Why(string reason) => reason switch
    {
        nameof(SigningRefusalReason.UnknownKey) => "the signer does not hold the keystore key they were sealed under",
        nameof(SigningRefusalReason.OperationUnsupported) =>
            "the signer cannot seal them under the passphrase (it has no keystore secondary passphrase, or it predates the re-seal), or does not recognise them as envelopes",
        nameof(SigningRefusalReason.IntegrityFailure) => "they do not open, or are not in the place they were sealed for",
        nameof(SigningRefusalReason.PurposeNotPermitted) => "the signer does not re-seal a secret of that kind",
        SealedSecretResealReport.Failed => "the call to the signer failed",
        SealedSecretResealReport.Changed => "their row changed while they were being re-sealed (the next pass looks again)",
        SealedSecretResealReport.NotWritten => "the new envelope could not be confirmed, so the old one stands",
        SealedSecretResealReport.Unreadable => "what is stored is not the text of an envelope",
        _ => $"the signer refused ({reason})",
    };

    private async Task AuditAsync(SealedSecretResealReport report)
    {
        if (report.Examined == 0 && report.ErasedEabKeys == 0)
            return;
        try
        {
            await _audit.LogAsync(AuditActionType.SealedSecretResealRun, null, "system", "SealedSecrets", null,
                new
                {
                    report.Resealed,
                    Left = report.Left,
                    report.AwaitingSettings,
                    report.AwaitingCmpSecrets,
                    report.AwaitingEabKeys,
                    report.ErasedEabKeys,
                    report.StoppedEarly,
                    report.WaitingOnSigner,
                    EnvelopeVersion = (int)WrappedSecretEnvelope.CurrentVersion,
                });
        }
        catch (Exception ex)
        {
            _logger.LogWarning("Sealed secrets: the audit entry for the re-seal pass could not be written ({Error}).", ex.GetType().Name);
        }
    }
}
