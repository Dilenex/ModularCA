using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;

namespace ModularCA.Keystore.Signing;

/// <summary>
/// The key generation a classified key belongs to (<c>docs/plans/ca-rekey-design.md</c>, section
/// 6): the CA, the generation's number and state, and the generation's head certificate.
/// </summary>
/// <param name="CaId">The CA whose key generation it is.</param>
/// <param name="Number">The generation's number: 1 for the key the CA was created with.</param>
/// <param name="State">The generation's state, one of <see cref="CaKeyGenerationEntity.States"/>.</param>
/// <param name="HeadCertificateId">The generation's head certificate; for the active generation, the CA row's current certificate.</param>
internal sealed record SignerKeyGeneration(Guid CaId, int Number, string State, Guid HeadCertificateId);

/// <summary>
/// What the signer reads of <c>CaKeyGenerations</c> when it classifies a key
/// (<see cref="ClassifyAsync"/>). The classification carries the generation and its state; the
/// policy for a key that is not active is applied in <c>InProcessSigningService.CaRekey.cs</c>.
/// </summary>
public sealed partial class InProcessSigningService
{
    /// <summary>
    /// The key generation of the key behind <paramref name="certificateId"/>. For a certificate a
    /// CA row names (<paramref name="ca"/>, as the classification found it): that CA's active
    /// generation, whose head and helper certificates the CA row names, or null while the CA has
    /// no generation row yet. For any other certificate: the generation that is not active whose
    /// head or helper certificate it is, or null. With it, the id of the generation's CA key
    /// (SHA-256 of its SubjectPublicKeyInfo, lower-case hex), which every certificate of the
    /// generation, its helpers' included, belongs to. A schema without the table, which a signer
    /// started before the node migrated the database may meet, reads as no generations.
    /// </summary>
    private static async Task<(SignerKeyGeneration? Generation, string? KeyId)> ReadKeyGenerationAsync(ModularCADbContext db, Guid certificateId,
        CertificateAuthorityEntity? ca, CancellationToken cancellationToken)
    {
        if (db.Model.FindEntityType(typeof(CaKeyGenerationEntity)) == null)
            return (null, null);
        try
        {
            if (ca != null)
            {
                var active = await db.CaKeyGenerations.AsNoTracking()
                    .Where(g => g.CertificateAuthorityId == ca.Id && g.State == CaKeyGenerationEntity.StateActive)
                    .Select(g => new { g.Generation, g.KeyId })
                    .FirstOrDefaultAsync(cancellationToken);
                return active == null ? (null, null)
                    : (new SignerKeyGeneration(ca.Id, active.Generation, CaKeyGenerationEntity.StateActive, ca.CertificateId ?? certificateId), active.KeyId);
            }

            var row = await db.CaKeyGenerations.AsNoTracking()
                .Where(g => g.State != CaKeyGenerationEntity.StateActive
                            && (g.HeadCertificateId == certificateId || g.OcspResponderCertificateId == certificateId
                                || g.TsaCertificateId == certificateId || g.CmpSigningCertificateId == certificateId))
                .OrderByDescending(g => g.Generation)
                .Select(g => new { g.CertificateAuthorityId, g.Generation, g.State, g.HeadCertificateId, g.KeyId })
                .FirstOrDefaultAsync(cancellationToken);
            return row == null ? (null, null) : (new SignerKeyGeneration(row.CertificateAuthorityId, row.Generation, row.State, row.HeadCertificateId), row.KeyId);
        }
        catch (DbException ex) when (ex.SqlState is "42P01" or "42703")
        {
            // undefined_table, undefined_column: the database is not yet at the schema with generations.
            return (null, null);
        }
    }

    /// <summary>
    /// The key generation the signer classifies <paramref name="key"/> under
    /// (<see cref="SignerKeyGeneration"/>), or null for a key it does not know or one no
    /// generation records. For tests and diagnostics; the state the signer applies is the
    /// classification's applied state.
    /// </summary>
    internal async Task<SignerKeyGeneration?> KeyGenerationAsync(KeyRef key, CancellationToken cancellationToken = default)
        => (await ClassifyAsync(key.CertificateId, cancellationToken))?.Generation;
}
