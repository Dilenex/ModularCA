using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The signer's half of retiring a CA key a re-key replaced (<c>docs/plans/ca-rekey-design.md</c>,
/// section 6): the key's last CRL (<see cref="FinalCrl"/>), and the retirement itself, after which
/// the key signs nothing ever again.
/// </summary>
/// <remarks>
/// <para>
/// <b>The last CRL.</b> A CRL whose context carries <see cref="FinalCrl.Protocol"/> is signed only
/// by a revocation-only CA key, only as a full CRL with a nextUpdate, only when it lists every
/// certificate the database records as issued by that key and not yet expired (but the key's own
/// certificates and its OCSP responder's, which keeps answering), none of them on hold, and only
/// when its nextUpdate is no earlier than the latest notAfter among them
/// (<see cref="JudgeFinalCrlAsync"/>). The journal records it with its context, so the signer knows
/// after a restart that the key's newest CRL is final (<see cref="SignerJournal.FinalCrlAsync"/>).
/// </para>
/// <para>
/// <b>Retirement</b> (<see cref="RetireCaKeyAsync"/>): under a ceremony context naming the CA, for
/// the head of a revocation-only key generation whose key the signer holds in software, never the
/// system signing CA's; under the <c>RetireCaKey</c> ceremony for exactly that generation and key,
/// or the scope's waiver; and only once the key's newest CRL is final. The signer records
/// <see cref="KeyOperationKind.Retired"/> in its journal with that CRL's number before it answers,
/// failing closed, and from then on refuses the key for everything. The key stays in the keystore.
/// </para>
/// </remarks>
public sealed partial class InProcessSigningService
{
    /// <summary>The one ceremony that licenses the retirement of a CA key.</summary>
    private static readonly HashSet<string> RetireKeyCeremonies = new(StringComparer.Ordinal) { RetireCaKeyCeremonyParameters.OperationType };

    /// <summary>For a signer without a journal: the final CRL each CA key signed last in this run, by key id.</summary>
    private readonly ConcurrentDictionary<string, (long Number, DateTime? NextUpdate)> _finalCrls = new(StringComparer.Ordinal);

    /// <summary>A final CRL about to be signed: the key's id, its number and nextUpdate.</summary>
    private sealed record FinalCrlSigned(string KeyId, long Number, DateTime? NextUpdate);

    /// <summary>
    /// Holds a CRL whose context asks for a final one (<see cref="FinalCrl.IsFinal"/>) to what the
    /// last CRL of a key must be; see the type's remarks. Returns what to record once it is signed,
    /// or the refusal; neither for a CRL that is not asked to be final.
    /// </summary>
    private async Task<(FinalCrlSigned? Final, SigningRefusedException? Refusal)> JudgeFinalCrlAsync(CachedOwner owner, KeyRef key, TbsCertificateList tbs,
        SigningContext context, CancellationToken cancellationToken)
    {
        if (!FinalCrl.IsFinal(context))
            return (null, null);
        if (owner.AppliedState != CaKeyGenerationEntity.StateRevocationOnly || owner.Generation == null)
            return (null, new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A final CRL is the last CRL of a CA key a re-key replaced; the key {key} of CA {owner.CaId} is {owner.AppliedState ?? CaKeyGenerationEntity.StateActive}, not RevocationOnly."));
        var (crl, problem) = SignerJournal.Read(tbs);
        if (crl == null)
            return (null, new SigningRefusedException(SigningRefusalReason.CrlNotContinuous, problem ?? "The CRL cannot be read."));
        if (crl.Delta)
            return (null, new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, "A final CRL is a full CRL; this one is a delta CRL."));
        if (crl.NextUpdate is not DateTime nextUpdate)
            return (null, new SigningRefusedException(SigningRefusalReason.EvidenceRequired, "A final CRL says until when it stands: this one has no nextUpdate."));
        var keyId = KeyIdOf(owner.Certificate);
        if (keyId == null)
            return (null, new SigningRefusedException(SigningRefusalReason.OperationUnsupported, $"The public key of {key} cannot be read."));

        var held = crl.Entries.Where(e => e.Value == 6).Select(e => e.Key).ToList();
        if (held.Count > 0)
            return (null, new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A final CRL lists no certificate on hold, since no later CRL could release it; {held.Count} are on hold: {string.Join(", ", held.Take(5))}{(held.Count > 5 ? ", ..." : string.Empty)}. Revoke them permanently first."));

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var caId = owner.CaId!.Value;
        var issuers = await db.CaCertificates.AsNoTracking()
            .Where(h => h.CertificateAuthorityId == caId && h.KeyId == keyId)
            .Select(h => h.CertificateId)
            .ToListAsync(cancellationToken);
        var head = owner.Generation.HeadCertificateId;
        if (!issuers.Contains(head))
            issuers.Add(head);
        // The key's OCSP responder keeps answering after retirement and is not revoked by it.
        var responder = await db.CaKeyGenerations.AsNoTracking()
            .Where(g => g.CertificateAuthorityId == caId && g.HeadCertificateId == head)
            .Select(g => g.OcspResponderCertificateId)
            .FirstOrDefaultAsync(cancellationToken);
        var thisUpdate = crl.ThisUpdate;
        var issued = await db.Certificates.AsNoTracking()
            .Where(c => c.IssuerCertificateId != null && issuers.Contains(c.IssuerCertificateId.Value) && !issuers.Contains(c.CertificateId)
                        && c.CertificateId != responder && c.NotAfter > thisUpdate)
            .Select(c => new { c.SerialNumber, c.NotAfter })
            .ToListAsync(cancellationToken);
        var missing = issued.Where(c => !crl.Entries.ContainsKey(CertificateUtil.NormalizeSerialForLookup(c.SerialNumber))).Select(c => c.SerialNumber).ToList();
        if (missing.Count > 0)
            return (null, new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A final CRL lists every certificate the key issued that has not expired; {missing.Count} are not listed: {string.Join(", ", missing.Take(5))}{(missing.Count > 5 ? ", ..." : string.Empty)}. Revoke them first."));
        if (issued.Count > 0 && issued.Max(c => c.NotAfter) is var latest && nextUpdate.AddSeconds(1) < DateTime.SpecifyKind(latest, DateTimeKind.Utc))
            return (null, new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                $"A final CRL stands until the last certificate it lists expires ({latest:O}); its nextUpdate is {nextUpdate:O}."));
        return (new FinalCrlSigned(keyId, crl.Number, nextUpdate), null);
    }

    /// <summary>
    /// Notes a CRL a CA key signed, once its record is written: a final one as the key's final CRL
    /// in this run, any other as ending what was final before. Kept for a signer with no journal;
    /// one with a journal reads it there.
    /// </summary>
    private void NoteCrlSigned(CachedOwner owner, FinalCrlSigned? final)
    {
        if (final != null)
            _finalCrls[final.KeyId] = (final.Number, final.NextUpdate);
        else if (KeyIdOf(owner.Certificate) is { } keyId)
            _finalCrls.TryRemove(keyId, out _);
    }

    /// <summary>The final CRL that is the newest CRL of the key <paramref name="keyId"/>: the journal's when the signer keeps one, else this run's.</summary>
    private async Task<(long Number, DateTime? NextUpdate)?> FinalCrlOfAsync(string keyId, byte[] spki)
    {
        if (_journal != null)
            return await _journal.FinalCrlAsync(spki);
        return _finalCrls.TryGetValue(keyId, out var final) ? final : null;
    }

    /// <summary>
    /// Retires the committed key of a CA a re-key replaced; see the type's remarks. A key the
    /// signer already recorded as retired is answered as done and nothing is recorded again.
    /// </summary>
    private async Task RetireCaKeyAsync(CachedOwner owner, KeyRef key, SigningContext context, CancellationToken cancellationToken)
    {
        await _keyOperationGate.WaitAsync(cancellationToken);
        try
        {
            var (refusal, plan) = await JudgeRetirementAsync(owner, key, context, cancellationToken);
            if (refusal == null && plan is { AlreadyDone: false })
            {
                try
                {
                    await RecordKeyOperationAsync(plan.CaId, plan.KeyHash, KeyOperationKind.Retired, plan.ActiveKeyHash, context.CeremonyId, context, (ulong)plan.FinalCrlNumber);
                }
                catch (SigningRefusedException recordRefusal)
                {
                    refusal = recordRefusal;
                }
                ForgetClassifications();
            }
            if (refusal != null)
            {
                await RecordAsync("RetireKey", context, key, null, allowed: false, refusal.Message, null, cancellationToken);
                throw refusal;
            }
            await RecordAsync("RetireKey", context, key, null, allowed: true,
                plan!.AlreadyDone
                    ? "The key was already retired; nothing was recorded again."
                    : $"The key of CA {plan.CaId} was retired after its final CRL, number {plan.FinalCrlNumber}; it signs nothing ever again.",
                plan.KeyHash, cancellationToken);
            if (!plan.AlreadyDone)
                _logger.LogWarning("Signer: key {Key} of CA {CaId} is retired after its final CRL (number {Number}); it signs nothing ever again.", key, plan.CaId, plan.FinalCrlNumber);
        }
        finally
        {
            _keyOperationGate.Release();
        }
    }

    /// <summary>What an allowed retirement records: the CA, the key's hash, the active key's hash, the final CRL's number, and whether nothing is left to record.</summary>
    private sealed record RetirementPlan(Guid CaId, byte[] KeyHash, byte[]? ActiveKeyHash, long FinalCrlNumber, bool AlreadyDone);

    /// <summary>Judges a retirement (see <see cref="RetireCaKeyAsync"/>) and works out what it records.</summary>
    private async Task<(SigningRefusedException? Refusal, RetirementPlan? Plan)> JudgeRetirementAsync(CachedOwner owner, KeyRef key, SigningContext context,
        CancellationToken cancellationToken)
    {
        if (context.Purpose != SigningPurpose.Ceremony)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"A CA key is retired only under a ceremony context, not {context.Purpose}."), null);
        if (context.CaId != owner.CaId || owner.CaId is not Guid caId)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch, $"The key {key} is a key of CA {owner.CaId}, not CA {context.CaId}."), null);
        if (owner.Generation is not { } generation || generation.HeadCertificateId != key.CertificateId)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"Certificate {key} is the head of no key generation of CA {caId} that a re-key replaced; only such a key is retired."), null);
        if (HoldToOwner(owner, context, key) is { } scopeRefusal)
            return (scopeRefusal, null);
        var keyHash = SpkiDigest(owner.Certificate);
        if (keyHash == null)
            return (new SigningRefusedException(SigningRefusalReason.OperationUnsupported, $"The public key of {key} cannot be read."), null);
        var keyId = Convert.ToHexStringLower(keyHash);

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, cancellationToken);
        var row = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.HeadCertificateId == key.CertificateId, cancellationToken);
        if (ca == null || row == null)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch, $"CA {caId} or the key generation of {key} is not on record."), null);
        if (IsSystemSigningCa(ca.Label))
            return (new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"CA {caId} is the system signing CA; retiring its keys is not built in this version."), null);
        if (!string.Equals(row.KeyStorageType, "Software", StringComparison.OrdinalIgnoreCase) || row.HsmKeyLabel != null)
            return (new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"Key generation {row.Generation} of CA {caId} is held on a token; this version retires only keys the signer holds in software."), null);

        var active = await CaPublicKeyAsync(caId, cancellationToken);
        var activeHash = active == null ? null : SHA256.HashData(active);
        var recorded = await RecordedStateAsync(keyId);
        if (recorded.State == CaKeyGenerationEntity.StateRetired)
            return (null, new RetirementPlan(caId, keyHash, activeHash, 0, AlreadyDone: true));
        if (row.State is not (CaKeyGenerationEntity.StateRevocationOnly or CaKeyGenerationEntity.StateRetired))
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Key generation {row.Generation} of CA {caId} is {row.State}; only a revocation-only key is retired."), null);
        if (recorded.State is not (null or CaKeyGenerationEntity.StateRevocationOnly))
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The signer recorded the key {key} as {recorded.State}; only a revocation-only key is retired."), null);

        if (await JudgeRetirementCeremonyAsync(db, ca, row, key, keyId, context, cancellationToken) is { } ceremonyRefusal)
            return (ceremonyRefusal, null);

        // A key the database already records as retired signs no CRL, so none is asked of it.
        long finalNumber = 0;
        if (row.State == CaKeyGenerationEntity.StateRevocationOnly)
        {
            var spki = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate)).GetDerEncoded();
            if (await FinalCrlOfAsync(keyId, spki) is not { } final)
                return (new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                    $"The newest CRL of the key {key} is not a final one. Its last CRL is signed first, and the key is retired only while that CRL is its newest."), null);
            finalNumber = final.Number;
        }
        else if (row.FinalCrlNumber is long recordedNumber)
        {
            finalNumber = recordedNumber;
        }
        return (null, new RetirementPlan(caId, keyHash, activeHash, finalNumber, AlreadyDone: false));
    }

    /// <summary>
    /// The ceremony a retirement runs under. One the context names must exist, be approved and
    /// unexpired, be a <c>RetireCaKey</c> ceremony of the CA's scope targeting the CA, and carry
    /// parameters for exactly this generation, key and head certificate; anything else is
    /// <see cref="SigningRefusalReason.CeremonyNotApproved"/>. With none named, the scope's policy
    /// decides (<see cref="JudgeCeremonyRequirementAsync"/>).
    /// </summary>
    private static async Task<SigningRefusedException?> JudgeRetirementCeremonyAsync(ModularCADbContext db, CertificateAuthorityEntity ca,
        CaKeyGenerationEntity generation, KeyRef key, string keyId, SigningContext context, CancellationToken cancellationToken)
    {
        if (context.CeremonyId is not Guid ceremonyId)
            return await JudgeCeremonyRequirementAsync(db, ca.SpaceId, cancellationToken);
        var ceremony = await db.KeyCeremonies.AsNoTracking().FirstOrDefaultAsync(c => c.Id == ceremonyId, cancellationToken);
        if (ceremony == null)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"No ceremony {ceremonyId} exists; the signer retires a CA key under a ceremony it can verify.");
        if (!string.Equals(ceremony.Status, "Approved", StringComparison.Ordinal))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} is {ceremony.Status}, not Approved.");
        if (ceremony.ExpiresAt <= DateTime.UtcNow)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} expired at {ceremony.ExpiresAt:O}; its approval no longer stands.");
        if (!RetireKeyCeremonies.Contains(ceremony.OperationType))
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} is a {ceremony.OperationType} ceremony; a CA key is retired only under a {RetireCaKeyCeremonyParameters.OperationType} ceremony.");
        if (ceremony.SpaceId != ca.SpaceId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} was approved for {DescribeScope(ceremony.SpaceId)}, not {DescribeScope(ca.SpaceId)}.");
        if (!Guid.TryParse(ceremony.TargetEntityId, out var target) || target != ca.Id)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} does not target CA {ca.Id}.");
        var parameters = ReadRetireParameters(ceremony.ParametersJson);
        if (parameters == null || parameters.CaId != ca.Id)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved, $"Ceremony {ceremonyId} carries no readable retirement of a key of CA {ca.Id}.");
        if (parameters.Generation != generation.Generation || !string.Equals(parameters.KeyId, keyId, StringComparison.OrdinalIgnoreCase)
            || parameters.HeadCertificateId != key.CertificateId)
            return new SigningRefusedException(SigningRefusalReason.CeremonyNotApproved,
                $"Ceremony {ceremonyId} was approved to retire key generation {parameters.Generation} of CA {ca.Id} (key {parameters.KeyId}, certificate {parameters.HeadCertificateId}), not generation {generation.Generation} with key {keyId} and certificate {key.CertificateId}.");
        return null;
    }

    /// <summary>The parameters of a <c>RetireCaKey</c> ceremony, or null when they cannot be read.</summary>
    private static RetireCaKeyCeremonyParameters? ReadRetireParameters(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return null;
        try
        {
            return JsonSerializer.Deserialize<RetireCaKeyCeremonyParameters>(json, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
