using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Signing;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The designation of the system key (<c>docs/plans/ca-rekey-design.md</c>, section 9.1 B,
/// step B1): what the signer checks before the keystore pins start to move to the system
/// signing CA's new key.
/// </summary>
public sealed partial class InProcessSigningService
{
    /// <inheritdoc />
    /// <remarks>
    /// Under a ceremony context naming the system signing CA. The ceremony that staged the new key
    /// approved this change too, as it approved the activation; the signer reads the key's
    /// recorded activation, not a ceremony of its own. The designation is recorded in the journal
    /// before any row changes, so a journal that cannot take it refuses the call; a stop after the
    /// record and before the rows leaves nothing designated, and the next call records it again.
    /// </remarks>
    public async Task<SystemKeyDesignationOutcome> DesignateSystemKeyAsync(KeyRef newKey, SigningContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newKey);
        ArgumentNullException.ThrowIfNull(context);

        await _keyOperationGate.WaitAsync(cancellationToken);
        try
        {
            var (refusal, plan) = await JudgeSystemKeyDesignationAsync(newKey, context, cancellationToken);
            var outcome = plan?.Outcome ?? SystemKeyDesignationOutcome.AlreadyMoved;
            if (refusal == null && plan is { Outcome: SystemKeyDesignationOutcome.Designated })
            {
                try
                {
                    await RecordKeyOperationAsync(plan.CaId, plan.NewKey, KeyOperationKind.SystemKeyDesignated, plan.OldKey, plan.CeremonyId, context);
                    var written = _persistence.DesignateNextSystemKey(Convert.ToHexStringLower(plan.OldKey), Convert.ToHexStringLower(plan.NewKey));
                    outcome = written switch
                    {
                        NextSignerDesignation.AlreadyPromoted => SystemKeyDesignationOutcome.AlreadyMoved,
                        NextSignerDesignation.AlreadyDesignated => SystemKeyDesignationOutcome.AlreadyDesignated,
                        _ => SystemKeyDesignationOutcome.Designated,
                    };
                }
                catch (SigningRefusedException recordRefusal)
                {
                    refusal = recordRefusal;
                }
                catch (Exception ex) when (ex is System.Security.SecurityException or NotSupportedException or InvalidOperationException
                                               or CryptographicException or DbUpdateException or IOException)
                {
                    refusal = new SigningRefusedException(SigningRefusalReason.IntegrityFailure,
                        $"The keystore rows could not be given the new system key as their next pin: {ex.Message}");
                }
            }
            if (refusal != null)
            {
                await RecordAsync("DesignateSystemKey", context, newKey, null, allowed: false, refusal.Message, null, cancellationToken);
                throw refusal;
            }
            await RecordAsync("DesignateSystemKey", context, newKey, null, allowed: true,
                outcome == SystemKeyDesignationOutcome.Designated ? null : $"Nothing was written: {outcome}.", null, cancellationToken);
            if (outcome == SystemKeyDesignationOutcome.Designated)
                _logger.LogWarning("Signer: key {NewKey} is designated the system key; the keystore files are signed by it and the pin moves at the signer's next start.", newKey);
            return outcome;
        }
        finally
        {
            _keyOperationGate.Release();
        }
    }

    /// <summary>What an allowed designation records: the system signing CA, both keys' hashes, the ceremony that staged the new key, and what is left to do.</summary>
    private sealed record SystemKeyPlan(Guid CaId, byte[] NewKey, byte[] OldKey, Guid? CeremonyId, SystemKeyDesignationOutcome Outcome);

    /// <summary>
    /// Judges a designation (see <see cref="DesignateSystemKeyAsync"/>): the preconditions of
    /// section 9.1 B, each read by the signer from its registry, its journal and its database.
    /// </summary>
    private async Task<(SigningRefusedException? Refusal, SystemKeyPlan? Plan)> JudgeSystemKeyDesignationAsync(KeyRef newKey, SigningContext context,
        CancellationToken cancellationToken)
    {
        if (JudgeKeyManagement(context) is { } management)
            return (management, null);
        if (context.Purpose != SigningPurpose.Ceremony)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The system key is designated only under a ceremony context, not {context.Purpose}."), null);
        if (context.CaId is not Guid caId)
            return (new SigningRefusedException(SigningRefusalReason.ContextRequired,
                "A designation of the system key names the system signing CA; this context names none."), null);

        _owners.TryRemove(newKey.CertificateId, out _);
        var owner = await ClassifyAsync(newKey.CertificateId, cancellationToken);
        if (owner is not { Kind: KeyKind.Ca, Generation: { } generation } || generation.CaId != caId || generation.HeadCertificateId != newKey.CertificateId)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"Certificate {newKey} is the head of no key generation of CA {caId}."), null);
        if (_keystore.GetPrivateKeyFor(owner.Certificate) is not SoftwarePrivateKeyHandle)
            return (new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                $"The signer holds no software key for {newKey}; the system key signs the keystore files, so it must be a key the signer holds in software."), null);
        if (HoldToOwner(owner, context, newKey) is { } scopeRefusal)
            return (scopeRefusal, null);

        using var scope = _scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
        var ca = await db.CertificateAuthorities.AsNoTracking().FirstOrDefaultAsync(c => c.Id == caId && !c.IsSshCa, cancellationToken);
        if (ca == null || !IsSystemSigningCa(ca.Label) || ca.SpaceId != null || ca.ParentCaId != null)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch,
                $"CA {caId} is not the system signing CA; only its key is ever the system key."), null);
        var row = await db.CaKeyGenerations.AsNoTracking()
            .FirstOrDefaultAsync(g => g.CertificateAuthorityId == caId && g.HeadCertificateId == newKey.CertificateId, cancellationToken);
        if (row == null)
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch, $"The key generation of {newKey} is not on record."), null);

        var newHash = SHA256.HashData(KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(owner.Certificate)).GetDerEncoded());
        var newId = Convert.ToHexStringLower(newHash);
        var pinned = KeystoreService.GetPinnedSignerSpki(db, KeyRef.DefaultKeystore)?.ToLowerInvariant();
        if (pinned == null)
            return (new SigningRefusedException(SigningRefusalReason.IntegrityFailure,
                $"The system keystore's row pins no key; run {KeystoreService.BackfillCommand} first."), null);
        if (pinned == newId)
            return (null, new SystemKeyPlan(caId, newHash, newHash, row.RekeyCeremonyId, SystemKeyDesignationOutcome.AlreadyMoved));
        var oldHash = Convert.FromHexString(pinned);

        if (row.State != CaKeyGenerationEntity.StateActive)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"Key generation {row.Generation} of the system signing CA is {row.State}, not Active; only its active key becomes the system key."), null);
        var recorded = await RecordedStateAsync(newId);
        if (_journal != null && recorded.State != CaKeyGenerationEntity.StateActive)
            return (new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted,
                $"The signer has not recorded {newKey} as the system signing CA's active key (it recorded {recorded.State ?? "nothing"}); activate the key first."), null);
        if (!await db.CaKeyGenerations.AsNoTracking().AnyAsync(g => g.CertificateAuthorityId == caId && g.KeyId == pinned, cancellationToken))
            return (new SigningRefusedException(SigningRefusalReason.CaMismatch,
                "The key pinned as the system key now is no earlier key of the system signing CA, so the pin is not moved from it."), null);
        var oldSigner = _keystore.GetSigners().FirstOrDefault(s => string.Equals(KeyIdOf(s.PublicCertificate), pinned, StringComparison.Ordinal));
        if (oldSigner == null || _keystore.GetPrivateKeyFor(oldSigner.PublicCertificate) is not SoftwarePrivateKeyHandle)
            return (new SigningRefusedException(SigningRefusalReason.OperationUnsupported,
                "The signer holds no software key for the system key pinned now; the move re-signs files that key signed and needs both keys in software."), null);

        var instanceId = await db.Settings.AsNoTracking().Where(s => s.Key == ReservedSettingKeys.InstanceId).Select(s => s.ValueJson).FirstOrDefaultAsync(cancellationToken);
        if (string.IsNullOrWhiteSpace(instanceId) || instanceId.Trim() is "\"\"" or "null")
            return (new SigningRefusedException(SigningRefusalReason.EvidenceRequired,
                "The instance identifier is not stored yet, and without it the identifier would follow the system key and the journal would be taken for another instance's. "
                + "Start the node once so it stores the identifier, then try again."), null);
        if (_journal?.SystemKeyChangeBlocker() is { } blocked)
            return (new SigningRefusedException(SigningRefusalReason.JournalUnavailable,
                $"The system key is not moved while {blocked}."), null);

        var next = KeystoreService.GetNextSignerSpki(db, KeyRef.DefaultKeystore)?.ToLowerInvariant();
        var outcome = next == newId ? SystemKeyDesignationOutcome.AlreadyDesignated : SystemKeyDesignationOutcome.Designated;
        return (null, new SystemKeyPlan(caId, newHash, oldHash, row.RekeyCeremonyId, outcome));
    }
}
